"""Unit tests for the SeaweedFS SFTP empty-password probe."""

from collections.abc import Callable
from typing import Self

import paramiko
import pytest

from agent.common import seaweedfs_sftp_probe

Decider = Callable[[str, str], bool]


class _FakeTransport:
    """Scripts paramiko.Transport auth behaviour for one simulated connection."""

    def __init__(self, decide: Decider) -> None:
        self._decide = decide
        self._authed = False
        self.banner_timeout: float | None = None
        self.auth_timeout: float | None = None
        self.closed = False

    def start_client(self, timeout: float | None = None) -> None:
        return None

    def auth_password(self, username: str, password: str) -> None:
        if self._decide(username, password) is True:
            self._authed = True
            return
        raise paramiko.AuthenticationException("auth failed")

    def is_authenticated(self) -> bool:
        return self._authed

    def close(self) -> None:
        self.closed = True


def _install(monkeypatch: pytest.MonkeyPatch, decide: Decider) -> None:
    monkeypatch.setattr(
        paramiko,
        "Transport",
        lambda _address: _FakeTransport(decide),
    )


def testConfirmEmptyPassword_whenKeyOnlyUserAcceptsEmpty_shouldBeVulnerable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty password accepted while the random control is rejected confirms."""

    def decide(username: str, password: str) -> bool:
        return username == "sftp" and password == ""

    _install(monkeypatch, decide)

    result = seaweedfs_sftp_probe.confirm_empty_password_auth("host", 2022)

    assert result.vulnerable is True
    assert result.username == "sftp"
    assert result.empty_accepted is True
    assert result.control_rejected is True
    assert "sftp" in (result.detail or "")


def testConfirmEmptyPassword_whenServerAcceptsAnything_shouldNotBeVulnerable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A server that also accepts the random control password is discarded."""
    _install(monkeypatch, lambda _user, _password: True)

    result = seaweedfs_sftp_probe.confirm_empty_password_auth("host", 2022)

    assert result.vulnerable is False


def testConfirmEmptyPassword_whenEveryEmptyAttemptIsRejected_shouldNotBeVulnerable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A fixed server rejects every empty password."""
    _install(monkeypatch, lambda _user, _password: False)

    result = seaweedfs_sftp_probe.confirm_empty_password_auth("host", 2022)

    assert result.vulnerable is False
    assert result.inconclusive is False


class _ControlErrorTransport(_FakeTransport):
    """Empty password succeeds, but the control connection raises a transport error."""

    def auth_password(self, username: str, password: str) -> None:
        if password == "":
            self._authed = True
            return
        raise paramiko.SSHException("control connection error")


def testConfirmEmptyPassword_whenControlConnectionErrors_shouldBeInconclusive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An inconclusive control must not be reported as a bypass."""
    monkeypatch.setattr(
        paramiko,
        "Transport",
        lambda _address: _ControlErrorTransport(lambda _u, _p: False),
    )

    result = seaweedfs_sftp_probe.confirm_empty_password_auth("host", 2022)

    assert result.vulnerable is False
    assert result.inconclusive is True


def testConfirmEmptyPassword_whenTransportCannotOpen_shouldBeInconclusive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unreachable server is inconclusive, not a clean negative."""

    def _raise(_address: tuple[str, int]) -> _FakeTransport:
        raise OSError("unreachable")

    monkeypatch.setattr(paramiko, "Transport", _raise)

    result = seaweedfs_sftp_probe.confirm_empty_password_auth("host", 2022)

    assert result.vulnerable is False
    assert result.inconclusive is True


def testConfirmEmptyPassword_whenTransportCannotOpen_stopsAfterOneAttempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A host-level transport failure is not retried for every candidate."""
    attempts: list[tuple[str, int]] = []

    def _raise(address: tuple[str, int]) -> _FakeTransport:
        attempts.append(address)
        raise OSError("unreachable")

    monkeypatch.setattr(paramiko, "Transport", _raise)

    result = seaweedfs_sftp_probe.confirm_empty_password_auth("host", 2022)

    assert result.vulnerable is False
    assert result.inconclusive is True
    assert attempts == [("host", 2022)]


def testIsSeaweedfsSftpBanner_whenSeaweedfsBanner_shouldBeTrue() -> None:
    assert (
        seaweedfs_sftp_probe.is_seaweedfs_sftp_banner("SSH-2.0-SeaweedFS-SFTP") is True
    )


def testIsSeaweedfsSftpBanner_whenOpenSSHBanner_shouldBeFalse() -> None:
    assert seaweedfs_sftp_probe.is_seaweedfs_sftp_banner("SSH-2.0-OpenSSH_9.6") is False


def testReadBanner_whenCalledTwice_shouldReuseTheSuccessfulRead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """accept() and check() share one banner exchange for the same target."""
    calls: list[tuple[str, int]] = []

    class _FakeSocket:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def settimeout(self, _timeout: float) -> None:
            return None

        def recv(self, _size: int) -> bytes:
            return b"SSH-2.0-SeaweedFS-SFTP\r\n"

    def _connect(address: tuple[str, int], timeout: float) -> _FakeSocket:
        calls.append(address)
        return _FakeSocket()

    seaweedfs_sftp_probe._read_banner_uncached.cache_clear()
    monkeypatch.setattr("socket.create_connection", _connect)

    first = seaweedfs_sftp_probe.read_banner("cache.host", 2022)
    second = seaweedfs_sftp_probe.read_banner("cache.host", 2022)

    assert first == "SSH-2.0-SeaweedFS-SFTP"
    assert second == first
    assert calls == [("cache.host", 2022)]
    seaweedfs_sftp_probe._read_banner_uncached.cache_clear()


def testReadBanner_whenBannerSplitAcrossReads_shouldReadToTheNewline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A banner delivered in fragments is reassembled, not truncated."""
    fragments = [b"SSH-2.0-Sea", b"weedFS-SFTP", b"\r\n"]

    class _FakeSocket:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def settimeout(self, _timeout: float) -> None:
            return None

        def recv(self, _size: int) -> bytes:
            return fragments.pop(0) if fragments else b""

    seaweedfs_sftp_probe._read_banner_uncached.cache_clear()
    monkeypatch.setattr(
        "socket.create_connection", lambda _address, timeout: _FakeSocket()
    )

    banner = seaweedfs_sftp_probe.read_banner("split.host", 2022)

    assert banner == "SSH-2.0-SeaweedFS-SFTP"
    assert fragments == []
    seaweedfs_sftp_probe._read_banner_uncached.cache_clear()


def testReadBanner_whenOneReadFails_shouldKeepTheOtherCachedBanner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed read is not cached and does not evict another target's banner."""
    calls: list[tuple[str, int]] = []

    class _FakeSocket:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def settimeout(self, _timeout: float) -> None:
            return None

        def recv(self, _size: int) -> bytes:
            return b"SSH-2.0-SeaweedFS-SFTP\r\n"

    def _connect(address: tuple[str, int], timeout: float) -> _FakeSocket:
        calls.append(address)
        if address[0] == "fail.host":
            raise OSError("silent service")
        return _FakeSocket()

    seaweedfs_sftp_probe._read_banner_uncached.cache_clear()
    monkeypatch.setattr("socket.create_connection", _connect)

    assert (
        seaweedfs_sftp_probe.read_banner("good.host", 2022) == "SSH-2.0-SeaweedFS-SFTP"
    )
    assert seaweedfs_sftp_probe.read_banner("fail.host", 2022) == ""
    assert (
        seaweedfs_sftp_probe.read_banner("good.host", 2022) == "SSH-2.0-SeaweedFS-SFTP"
    )
    assert calls.count(("good.host", 2022)) == 1
    seaweedfs_sftp_probe._read_banner_uncached.cache_clear()


def testOpenTransport_whenCreated_shouldBoundTheAuthPhase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The auth phase is bounded by the same timeout as the handshake."""
    created: list[_FakeTransport] = []

    def _factory(_address: tuple[str, int]) -> _FakeTransport:
        transport = _FakeTransport(lambda _user, _password: False)
        created.append(transport)
        return transport

    monkeypatch.setattr(paramiko, "Transport", _factory)

    seaweedfs_sftp_probe.confirm_empty_password_auth("host", 2022, usernames=("sftp",))

    assert created
    assert created[0].auth_timeout == seaweedfs_sftp_probe.DEFAULT_TIMEOUT_SECONDS
