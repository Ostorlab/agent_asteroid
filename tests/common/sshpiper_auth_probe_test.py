"""Unit tests for the CVE-2026-160651 sshpiper password differential."""

import socket
import time
import typing
from unittest import mock

import paramiko
import pytest

from agent.common import sshpiper_auth_probe

OPEN_FAIL = "open-fail"
Outcome = bool | Exception | str


class _FakeTransport:
    """A scripted paramiko.Transport that records its lifecycle."""

    instances: typing.ClassVar[list["_FakeTransport"]] = []

    def __init__(
        self,
        sock: object,
        outcomes: list[Outcome],
        fail_open: bool = False,
    ) -> None:
        self.sock = sock
        self._outcomes = outcomes
        self._fail_open = fail_open
        self.authenticated = False
        self.closed = False
        self.banner_timeout: float | None = None
        self.auth_timeout: float | None = None
        self.start_client_timeout: float | None = None
        self.received: list[tuple[str, str]] = []
        _FakeTransport.instances.append(self)

    def start_client(self, timeout: float | None = None) -> None:
        self.start_client_timeout = timeout
        if self._fail_open:
            raise paramiko.SSHException("transport open failed")

    def auth_password(self, username: str, password: str) -> None:
        self.received.append((username, password))
        outcome = self._outcomes.pop(0) if self._outcomes else False
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is not True:
            raise paramiko.AuthenticationException("rejected")
        self.authenticated = True

    def is_authenticated(self) -> bool:
        return self.authenticated

    def close(self) -> None:
        self.closed = True


class _FakeConnection:
    """A stand-in socket returned by create_connection."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _FakeSocket:
    """A scripted socket for read_banner tests."""

    def __init__(self, chunks: list[bytes], error: Exception | None = None) -> None:
        self._chunks = chunks
        self._error = error

    def __enter__(self) -> typing.Self:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def settimeout(self, _timeout: float) -> None:
        return None

    def recv(self, _size: int) -> bytes:
        if self._error is not None:
            raise self._error
        return self._chunks.pop(0) if self._chunks else b""


@pytest.fixture(autouse=True)
def _reset_instances() -> None:
    _FakeTransport.instances = []
    sshpiper_auth_probe._read_banner_uncached.cache_clear()


def _install(monkeypatch: pytest.MonkeyPatch, outcomes: list[Outcome]) -> None:
    queue = list(outcomes)

    def factory(sock: object) -> _FakeTransport:
        outcome = queue.pop(0) if queue else False
        fail_open = outcome == OPEN_FAIL
        return _FakeTransport(
            sock,
            [] if fail_open else [outcome],
            fail_open=fail_open,
        )

    monkeypatch.setattr(paramiko, "Transport", factory)
    monkeypatch.setattr(
        socket, "create_connection", lambda *_a, **_k: _FakeConnection()
    )
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)


def testIsSshpiper_requiresPrefixAndProductMarker() -> None:
    """The identification string must be SSH 2.0 and name SSHPiper."""
    assert sshpiper_auth_probe.is_sshpiper("SSH-2.0-SSHPiper") is True
    assert sshpiper_auth_probe.is_sshpiper("SSH-1.99-SSHPiper") is False
    assert sshpiper_auth_probe.is_sshpiper("SSH-2.0-OpenSSH_9.9 SSHPiper") is False
    assert sshpiper_auth_probe.is_sshpiper("") is False


def testReadBanner_whenBannerSplitAcrossReads_shouldReassembleToNewline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A banner split across TCP packets is read to its terminator."""
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *_a, **_k: _FakeSocket([b"SSH-2.0-SSH", b"Piper\r\n"]),
    )

    assert sshpiper_auth_probe.read_banner("host", 22) == "SSH-2.0-SSHPiper"


def testReadBanner_whenCalledTwice_shouldReuseSuccessfulRead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A successful banner read is cached for accept() and check()."""
    calls = {"n": 0}

    def connect(*_a: object, **_k: object) -> _FakeSocket:
        calls["n"] += 1
        return _FakeSocket([b"SSH-2.0-SSHPiper\r\n"])

    monkeypatch.setattr(socket, "create_connection", connect)

    assert sshpiper_auth_probe.read_banner("cache.host", 22) == "SSH-2.0-SSHPiper"
    assert sshpiper_auth_probe.read_banner("cache.host", 22) == "SSH-2.0-SSHPiper"
    assert calls["n"] == 1


def testReadBanner_whenConnectionFails_shouldReturnEmpty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A connection error is an empty banner, not an exception."""

    def fail(*_a: object, **_k: object) -> _FakeSocket:
        raise OSError("no route")

    monkeypatch.setattr(socket, "create_connection", fail)

    assert sshpiper_auth_probe.read_banner("host", 22) == ""


def testReadBanner_whenHostIsNotIDNA_shouldReturnEmpty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-IDNA host name is an empty banner, not a UnicodeError."""

    def fail(*_a: object, **_k: object) -> _FakeSocket:
        raise UnicodeError("encoding with 'idna' codec failed")

    monkeypatch.setattr(socket, "create_connection", fail)

    assert sshpiper_auth_probe.read_banner("bad host", 22) == ""


def testReadBanner_whenOneReadFails_shouldNotCacheFailureOrEvictOtherHost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed read is not cached and does not evict another target's banner."""
    calls: list[tuple[str, int]] = []

    def connect(address: tuple[str, int], timeout: float) -> _FakeSocket:
        calls.append(address)
        if address[0] == "fail.host":
            raise OSError("connection refused")
        return _FakeSocket([b"SSH-2.0-SSHPiper\r\n"])

    monkeypatch.setattr(socket, "create_connection", connect)

    assert sshpiper_auth_probe.read_banner("good.host", 22) == "SSH-2.0-SSHPiper"
    assert sshpiper_auth_probe.read_banner("fail.host", 22) == ""
    assert sshpiper_auth_probe.read_banner("fail.host", 22) == ""
    assert sshpiper_auth_probe.read_banner("good.host", 22) == "SSH-2.0-SSHPiper"
    assert calls == [("good.host", 22), ("fail.host", 22), ("fail.host", 22)]


def testReadBanner_whenReadTimeout_shouldReturnEmpty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A read timeout is an empty banner, not an exception."""
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *_a, **_k: _FakeSocket([], error=TimeoutError("slow")),
    )

    assert sshpiper_auth_probe.read_banner("host", 22) == ""


def testProbe_whenTwoDistinctPasswordsSucceed_shouldConfirmAndCloseEveryTransport() -> (
    None
):
    """Two accepted passwords confirm the bypass; every transport is closed and bounded."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [True, True])
        monkeypatch.setattr(time, "monotonic", lambda: 100.0)
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, usernames=("hello",)
        )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is True
    assert result.username == "hello"
    assert result.first_accepted and result.second_accepted
    assert len(_FakeTransport.instances) == 2
    assert all(transport.closed for transport in _FakeTransport.instances)
    for transport in _FakeTransport.instances:
        assert (
            transport.auth_timeout,
            transport.banner_timeout,
            transport.start_client_timeout,
        ) == (
            sshpiper_auth_probe.DEFAULT_TIMEOUT_SECONDS,
            sshpiper_auth_probe.DEFAULT_TIMEOUT_SECONDS,
            sshpiper_auth_probe.DEFAULT_TIMEOUT_SECONDS,
        )
    first, second = _FakeTransport.instances
    assert first.received[0][1] != second.received[0][1]


def testProbe_whenSecondPasswordRejected_shouldNotConfirmAndCloseTransports() -> None:
    """A single accepted password is inconclusive; the transport is closed."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [True, False])
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, usernames=("hello",)
        )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is False
    assert len(_FakeTransport.instances) == 2
    assert all(transport.closed for transport in _FakeTransport.instances)


def testProbe_whenPasswordRejected_shouldNotConfirmAndCloseTransport() -> None:
    """A definitive rejection is not a finding and the connection is closed."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [False])
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, usernames=("hello",)
        )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is False
    assert len(_FakeTransport.instances) == 1
    assert _FakeTransport.instances[0].closed is True


def testProbe_whenConnectRaisesUnicodeError_shouldStopWithoutFinding() -> None:
    """A non-IDNA host is a host-level open failure, not an unhandled crash."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [])

        def fail(*_a: object, **_k: object) -> _FakeConnection:
            raise UnicodeError("encoding with 'idna' codec failed")

        monkeypatch.setattr(socket, "create_connection", fail)
        result = sshpiper_auth_probe.confirm_password_bypass(
            "bad host", 2222, usernames=("one", "two")
        )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is False
    assert _FakeTransport.instances == []


def testProbe_whenTransportOpenFails_shouldStopAndCloseTheHalfOpenTransport() -> None:
    """An open failure is host-level: the probe stops after one closed transport."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [OPEN_FAIL])
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, usernames=("one", "two", "three")
        )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is False
    assert len(_FakeTransport.instances) == 1
    assert _FakeTransport.instances[0].closed is True


def testProbe_whenAuthPhaseRaises_shouldBeInconclusiveAndCloseTransport() -> None:
    """A transport/auth error after open is inconclusive and does not stop the loop."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [paramiko.SSHException("auth phase failed"), False])
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, usernames=("one", "two")
        )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is False
    assert len(_FakeTransport.instances) == 2
    assert all(transport.closed for transport in _FakeTransport.instances)


def testProbe_stopsAtDeadlineBeforeOpeningAConnection() -> None:
    """The shared deadline stops the probe before a further connection."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [])
        with mock.patch(
            "agent.common.sshpiper_auth_probe.time.monotonic",
            side_effect=[0.0, 999.0],
        ):
            result = sshpiper_auth_probe.confirm_password_bypass(
                "vuln.host", 2222, usernames=("one", "two")
            )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is False
    assert _FakeTransport.instances == []


def testProbe_whenDeadlineNears_shouldClampTheAttemptTimeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each attempt receives the smaller of the per-connection and remaining budget."""
    _install(monkeypatch, [False])

    with mock.patch(
        "agent.common.sshpiper_auth_probe.time.monotonic",
        side_effect=[0.0] + [40.0] * 20,
    ):
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, timeout=6.0, deadline=45.0, usernames=("one",)
        )

    assert result.vulnerable is False
    transport = _FakeTransport.instances[0]
    assert (
        transport.auth_timeout,
        transport.banner_timeout,
        transport.start_client_timeout,
    ) == (5.0, 5.0, 5.0)
    assert transport.closed is True


def testProbe_withoutUsernames_shouldTryRandomCatchAllThenFixedList(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default candidate set covers a regex catch-all before the fixed names."""
    _install(
        monkeypatch, [False] * (1 + len(sshpiper_auth_probe.FIXED_CANDIDATE_USERNAMES))
    )

    result = sshpiper_auth_probe.confirm_password_bypass("vuln.host", 2222)

    assert result.vulnerable is False
    attempted = [t.received[0][0] for t in _FakeTransport.instances]
    assert len(attempted) == 1 + len(sshpiper_auth_probe.FIXED_CANDIDATE_USERNAMES)
    assert attempted[0].startswith("svc")
    assert tuple(attempted[1:]) == sshpiper_auth_probe.FIXED_CANDIDATE_USERNAMES


def testProbe_usesOnlyTheGivenUsernames() -> None:
    """The probe attempts exactly the bounded usernames it was given."""
    monkeypatch = pytest.MonkeyPatch()
    try:
        _install(monkeypatch, [False, False])
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, usernames=("alpha", "beta")
        )
    finally:
        monkeypatch.undo()

    assert result.vulnerable is False
    assert [t.received[0][0] for t in _FakeTransport.instances] == ["alpha", "beta"]
    assert all(t.closed for t in _FakeTransport.instances)
