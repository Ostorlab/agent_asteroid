"""Unit tests for the CVE-2026-160651 sshpiper password differential."""

import typing
from unittest import mock

import paramiko
import pytest

from agent.common import sshpiper_auth_probe


class _FakeTransport:
    """A scripted paramiko.Transport that records its lifecycle."""

    instances: typing.ClassVar[list["_FakeTransport"]] = []

    def __init__(
        self, address: tuple[str, int], outcomes: list[bool | Exception]
    ) -> None:
        self.address = address
        self._outcomes = outcomes
        self.authenticated = False
        self.closed = False
        self.banner_timeout: float | None = None
        self.received: list[tuple[str, str]] = []
        _FakeTransport.instances.append(self)

    def start_client(self, timeout: float | None = None) -> None:
        self.banner_timeout = timeout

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


@pytest.fixture(autouse=True)
def _reset_instances() -> None:
    _FakeTransport.instances = []


def _install(monkeypatch: pytest.MonkeyPatch, outcomes: list[bool | Exception]) -> None:
    queue = list(outcomes)

    def factory(address: tuple[str, int]) -> _FakeTransport:
        return _FakeTransport(address, [queue.pop(0) if queue else False])

    monkeypatch.setattr(paramiko, "Transport", factory)


def testIsSshpiper_requiresPrefixAndProductMarker() -> None:
    """The identification string must be SSH 2.0 and name SSHPiper."""
    assert sshpiper_auth_probe.is_sshpiper("SSH-2.0-SSHPiper") is True
    assert sshpiper_auth_probe.is_sshpiper("SSH-1.99-SSHPiper") is False
    assert sshpiper_auth_probe.is_sshpiper("SSH-2.0-OpenSSH_9.9 SSHPiper") is False
    assert sshpiper_auth_probe.is_sshpiper("") is False


def testProbe_whenTwoDistinctPasswordsSucceed_shouldConfirmAndCloseEveryTransport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two accepted random passwords confirm the bypass; every transport is closed."""
    _install(monkeypatch, [True, True])

    result = sshpiper_auth_probe.confirm_password_bypass(
        "vuln.host", 2222, usernames=("hello",)
    )

    assert result.vulnerable is True
    assert result.username == "hello"
    assert result.first_accepted and result.second_accepted
    assert len(_FakeTransport.instances) == 2
    assert all(transport.closed for transport in _FakeTransport.instances)
    first, second = _FakeTransport.instances
    assert first.received[0][1] != second.received[0][1]


def testProbe_whenSecondPasswordRejected_shouldNotConfirmAndCloseTransports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A single accepted password is inconclusive; the transport is closed."""
    _install(monkeypatch, [True, False])

    result = sshpiper_auth_probe.confirm_password_bypass(
        "vuln.host", 2222, usernames=("hello",)
    )

    assert result.vulnerable is False
    assert len(_FakeTransport.instances) == 2
    assert all(transport.closed for transport in _FakeTransport.instances)


def testProbe_whenPasswordRejected_shouldNotConfirmAndCloseTransport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A definitive rejection is not a finding and the connection is closed."""
    _install(monkeypatch, [False])

    result = sshpiper_auth_probe.confirm_password_bypass(
        "vuln.host", 2222, usernames=("hello",)
    )

    assert result.vulnerable is False
    assert len(_FakeTransport.instances) == 1
    assert _FakeTransport.instances[0].closed is True


def testProbe_whenStartClientRaises_shouldBeInconclusiveAndCloseTransport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A transport failure exercises the close-on-failure path and is not a finding."""
    _install(monkeypatch, [paramiko.SSHException("connection failed")])

    result = sshpiper_auth_probe.confirm_password_bypass(
        "vuln.host", 2222, usernames=("hello",)
    )

    assert result.vulnerable is False
    assert len(_FakeTransport.instances) == 1
    assert _FakeTransport.instances[0].closed is True


def testProbe_stopsAtDeadlineBeforeOpeningAConnection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The shared deadline stops the probe before a further connection."""
    _install(monkeypatch, [])

    with mock.patch(
        "agent.common.sshpiper_auth_probe.time.monotonic", side_effect=[0.0, 999.0]
    ):
        result = sshpiper_auth_probe.confirm_password_bypass(
            "vuln.host", 2222, usernames=("one", "two")
        )

    assert result.vulnerable is False
    assert _FakeTransport.instances == []


def testProbe_usesOnlyTheGivenUsernames(monkeypatch: pytest.MonkeyPatch) -> None:
    """The probe attempts exactly the bounded usernames it was given."""
    _install(monkeypatch, [False, False])

    result = sshpiper_auth_probe.confirm_password_bypass(
        "vuln.host", 2222, usernames=("alpha", "beta")
    )

    assert result.vulnerable is False
    assert [t.received[0][0] for t in _FakeTransport.instances] == ["alpha", "beta"]
    assert all(t.closed for t in _FakeTransport.instances)
