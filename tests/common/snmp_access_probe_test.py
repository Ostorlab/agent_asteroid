"""Unit tests for the read-only SNMP community-authorization probe."""

from __future__ import annotations

import gc
import os
import typing

import pytest
from pysnmp.proto import rfc1902
from pytest_mock import plugin

from agent.common import snmp_access_probe


def _patch_get(
    monkeypatch: pytest.MonkeyPatch,
    result: typing.Any,
) -> None:
    async def _get(host: str, port: int, community: str, timeout: float) -> typing.Any:
        return result

    monkeypatch.setattr(snmp_access_probe, "_get", _get)


def testProbe_whenErrorIndication_returnsNoResponse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing response is inconclusive, not a clean negative."""
    _patch_get(monkeypatch, ("timeout", 0, 0, ()))

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is False
    assert result.net_snmp is False
    assert "no SNMP response" in result.evidence


def testProbe_whenErrorStatus_returnsNotAnswered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-zero SNMP error status is inconclusive."""
    _patch_get(monkeypatch, (None, 2, 1, ()))

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is False
    assert "SNMP error status: 2" in result.evidence


def testProbe_whenUcdMemoryScalar_attributesNetSnmp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The UCD memory scalar attributes the misbuild without a version."""
    var_binds = (
        (
            rfc1902.ObjectIdentifier(snmp_access_probe.UCD_MEM_TOTAL_REAL_OID),
            rfc1902.Integer(123456),
        ),
    )
    _patch_get(monkeypatch, (None, 0, 0, var_binds))

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is True
    assert result.net_snmp is True
    assert "UCD-SNMP-MIB memTotalReal=123456" in result.evidence


def testProbe_whenNetSnmpLinuxSysObjectId_attributesNetSnmp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Net-SNMP Linux sysObjectID is a second attribution signal."""
    var_binds = (
        (
            rfc1902.ObjectIdentifier(snmp_access_probe.SYS_OBJECT_ID_OID),
            rfc1902.ObjectIdentifier(snmp_access_probe.NET_SNMP_LINUX_SYS_OBJECT_ID),
        ),
    )
    _patch_get(monkeypatch, (None, 0, 0, var_binds))

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is True
    assert result.net_snmp is True
    assert result.sys_object_id == snmp_access_probe.NET_SNMP_LINUX_SYS_OBJECT_ID


def testProbe_whenModuleNamePresent_attributesNetSnmp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-empty nsModuleName is the third attribution signal."""
    var_binds = (
        (
            rfc1902.ObjectIdentifier(snmp_access_probe.NS_MODULE_NAME_OID),
            rfc1902.OctetString("snmpd"),
        ),
    )
    _patch_get(monkeypatch, (None, 0, 0, var_binds))

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is True
    assert result.net_snmp is True
    assert "nsModuleName present" in result.evidence


def testProbe_whenOnlyLookalikeSysDescr_doesNotAttribute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A generic agent that answers is not attributed to Net-SNMP."""
    var_binds = (
        (
            rfc1902.ObjectIdentifier(snmp_access_probe.SYS_DESCR_OID),
            rfc1902.OctetString("Generic SNMP Agent"),
        ),
    )
    _patch_get(monkeypatch, (None, 0, 0, var_binds))

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is True
    assert result.net_snmp is False
    assert result.sys_descr == "Generic SNMP Agent"
    assert "sysDescr='Generic SNMP Agent'" in result.evidence


def testProbe_whenTransportError_returnsNotAnswered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An OSError is reported as a transport error, not as a negative answer."""

    async def _get(host: str, port: int, community: str, timeout: float) -> typing.Any:
        raise OSError("network unreachable")

    monkeypatch.setattr(snmp_access_probe, "_get", _get)

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is False
    assert "SNMP transport error" in result.evidence


def testProbe_whenQuerying_closesSnmpEngine(mocker: plugin.MockerFixture) -> None:
    """The SNMP engine is closed after the request, even on a transport error."""
    engine = mocker.patch("agent.common.snmp_access_probe.snmp_asyncio.SnmpEngine")
    mocker.patch(
        "agent.common.snmp_access_probe.snmp_asyncio.getCmd",
        new=mocker.AsyncMock(side_effect=OSError("network unreachable")),
    )

    result = snmp_access_probe.probe("192.0.2.1")

    assert result.answered is False
    engine.return_value.closeDispatcher.assert_called_once_with()


@pytest.mark.skipif(os.path.isdir("/proc/self/fd") is False, reason="requires procfs")
def testProbe_whenNoSnmpResponse_releasesUdpSocket() -> None:
    """A real engine is opened and closed per probe, leaving no file descriptor behind."""
    snmp_access_probe.probe("127.0.0.1", port=9, timeout=0.05)
    gc.collect()
    open_descriptors = len(os.listdir("/proc/self/fd"))

    for _ in range(2):
        result = snmp_access_probe.probe("127.0.0.1", port=9, timeout=0.05)

    assert result.answered is False
    assert len(os.listdir("/proc/self/fd")) == open_descriptors
