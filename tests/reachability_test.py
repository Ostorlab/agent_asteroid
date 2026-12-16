"""Unit tests for the reachability module."""

import socket

from pytest_mock import plugin

from agent import definitions, reachability


def _target(host: str, port: int = 443, scheme: str = "https") -> definitions.Target:
    return definitions.Target(scheme=scheme, host=host, port=port)


def testIsTargetReachable_whenConnectionOpens_returnsTrue(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("socket.create_connection")

    assert reachability.is_target_reachable(_target("example.com")) is True


def testIsTargetReachable_whenHostDoesNotResolve_returnsFalse(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("socket.create_connection", side_effect=socket.gaierror)

    assert reachability.is_target_reachable(_target("nope.example.com")) is False


def testIsTargetReachable_whenConnectionTimesOut_returnsFalse(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("socket.create_connection", side_effect=TimeoutError)

    assert reachability.is_target_reachable(_target("example.com")) is False


def testIsTargetReachable_whenConnectionRefused_returnsFalse(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("socket.create_connection", side_effect=ConnectionRefusedError)

    assert reachability.is_target_reachable(_target("example.com")) is False


def testIsTargetReachable_whenHostnameIsNotIdnaEncodable_returnsFalse(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("socket.create_connection", side_effect=UnicodeError)

    assert reachability.is_target_reachable(_target("bad..host")) is False


def testFilterReachableTargets_whenSomeTargetsUnreachable_keepsOnlyReachableOnes(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch(
        "agent.reachability.is_target_reachable",
        side_effect=lambda target, timeout: "dead" not in target.host,
    )
    live = _target("live.example.com")
    dead = _target("dead.example.com")
    other_live = _target("other.example.com", port=80)

    targets = reachability.filter_reachable_targets([live, dead, other_live])

    assert targets == [live, other_live]


def testFilterReachableTargets_whenNoTargets_returnsEmptyList() -> None:
    assert reachability.filter_reachable_targets([]) == []


def testIsTargetReachable_whenDatagramScheme_doesNotAttemptTcp(
    mocker: plugin.MockerFixture,
) -> None:
    """A UDP/SNMP target cannot answer a TCP connect but must not be dropped."""
    connect = mocker.patch("socket.create_connection")
    resolve = mocker.patch("socket.getaddrinfo")

    assert (
        reachability.is_target_reachable(_target("snmp.example.com", 161, "udp"))
        is True
    )
    assert (
        reachability.is_target_reachable(_target("snmp.example.com", 161, "snmp"))
        is True
    )
    connect.assert_not_called()
    assert resolve.call_count == 2


def testIsTargetReachable_whenDatagramHostDoesNotResolve_returnsFalse(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("socket.create_connection")
    mocker.patch("socket.getaddrinfo", side_effect=socket.gaierror)

    assert (
        reachability.is_target_reachable(_target("nope.example.com", 161, "udp"))
        is False
    )


def testIsTargetReachable_whenDatagramHostnameIsNotIdnaEncodable_returnsFalse(
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("socket.create_connection")
    mocker.patch("socket.getaddrinfo", side_effect=UnicodeError)

    assert reachability.is_target_reachable(_target("bad..host", 161, "udp")) is False


def testFilterReachableTargets_whenDatagramTargetIsPresent_keepsIt(
    mocker: plugin.MockerFixture,
) -> None:
    """The TCP reachability gate keeps datagram targets for their own probes."""
    mocker.patch("socket.create_connection")
    mocker.patch("socket.getaddrinfo")
    udp = _target("snmp.example.com", 161, "udp")
    live = _target("live.example.com")

    assert reachability.filter_reachable_targets([udp, live]) == [udp, live]
