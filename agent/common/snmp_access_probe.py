"""Read-only SNMP community-authorization probe for CVE-2026-151973.

Net-SNMP 5.10.pre2 through 5.10.rc1 silently omits the mibII VACM access-control
modules on Linux builds whose toolchain lacks ``netlink/route/addr.h``. Without
an access-control module ``snmpd`` accepts every SNMPv1/SNMPv2c request, so an
unauthenticated attacker can read the agent and write
``NET-SNMP-EXTEND-MIB::nsExtendConfigTable`` to run a command as the snmpd user.

The probe sends one SNMPv2c GET with a community string generated locally for
this request. A correctly built or patched agent silently drops an unknown
community; the affected misbuild answers with its own data. The GET is read-only:
no SET, no extend-table write and no command execution is attempted. It has no
dependency on the ostorlab agent framework so it can be exercised directly
against a lab agent.

The agent's VACM modules are part of the ``mibII`` group, so the misbuild also
loses ``sysDescr``/``sysObjectID``. Attribution therefore uses the UCD-SNMP-MIB
memory scalar (enterprise OID 1.3.6.1.4.1.2021), which the default
``ucd-snmp/memory_linux`` module still provides, plus ``sysObjectID`` when the
agent has it.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import secrets
import typing

from pysnmp import error as pysnmp_errors
from pysnmp.hlapi import asyncio as snmp_asyncio
from pysnmp.proto import rfc1902

logger = logging.getLogger(__name__)

SYS_DESCR_OID = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID_OID = "1.3.6.1.2.1.1.2.0"
UCD_MEM_TOTAL_REAL_OID = "1.3.6.1.4.1.2021.4.5.0"
NS_MODULE_NAME_OID = "1.3.6.1.4.1.8072.1.3.2.3.1.2.1"
NET_SNMP_LINUX_SYS_OBJECT_ID = "1.3.6.1.4.1.8072.3.2.10"
DEFAULT_TIMEOUT_SECONDS = 4.0
COMMUNITY_PREFIX = "ostorlab-snmp-"


@dataclasses.dataclass(frozen=True)
class SnmpAccessProbeResult:
    """Outcome of the read-only community-authorization probe.

    ``answered`` is True only when the agent returned a well-formed response to
    the locally generated community. ``net_snmp`` records whether the response
    carried a Net-SNMP-specific object, which attributes the product without
    relying on a version banner.
    """

    answered: bool = False
    net_snmp: bool = False
    sys_descr: str | None = None
    sys_object_id: str | None = None
    evidence: str = ""


def _text(value: object) -> str | None:
    if isinstance(value, rfc1902.OctetString):
        return str(value.prettyPrint())
    return None


async def _get(host: str, port: int, community: str, timeout: float) -> typing.Any:
    """Send the SNMP GET and close the engine before the event loop ends."""
    engine = snmp_asyncio.SnmpEngine()
    try:
        return await snmp_asyncio.getCmd(
            engine,
            snmp_asyncio.CommunityData(community, mpModel=1),
            snmp_asyncio.UdpTransportTarget((host, port), timeout=timeout, retries=0),
            snmp_asyncio.ContextData(),
            snmp_asyncio.ObjectType(snmp_asyncio.ObjectIdentity(SYS_DESCR_OID)),
            snmp_asyncio.ObjectType(snmp_asyncio.ObjectIdentity(SYS_OBJECT_ID_OID)),
            snmp_asyncio.ObjectType(
                snmp_asyncio.ObjectIdentity(UCD_MEM_TOTAL_REAL_OID)
            ),
            snmp_asyncio.ObjectType(snmp_asyncio.ObjectIdentity(NS_MODULE_NAME_OID)),
            lookupMib=False,
        )
    finally:
        engine.closeDispatcher()


def probe(
    host: str, port: int = 161, timeout: float = DEFAULT_TIMEOUT_SECONDS
) -> SnmpAccessProbeResult:
    """Send one SNMPv2c GET with a freshly generated community string.

    Args:
        host: Target host or IP address.
        port: SNMP UDP port (default 161).
        timeout: Per-request timeout in seconds.

    Returns:
        The probe outcome. Transport errors, timeouts and SNMP error statuses
        yield ``answered=False`` and are inconclusive, never a clean negative.
    """
    community = f"{COMMUNITY_PREFIX}{secrets.token_hex(12)}"
    try:
        error_indication, error_status, error_index, var_binds = asyncio.run(
            _get(host, port, community, timeout)
        )
    except pysnmp_errors.PySnmpError as error:
        logger.info("SNMP probe error for %s:%s: %s", host, port, error)
        return SnmpAccessProbeResult(evidence=f"SNMP probe error: {error}")
    except (OSError, ValueError) as error:
        logger.info("SNMP probe transport error for %s:%s: %s", host, port, error)
        return SnmpAccessProbeResult(evidence=f"SNMP transport error: {error}")

    if error_indication is not None:
        logger.info(
            "SNMP probe got no response from %s:%s: %s", host, port, error_indication
        )
        return SnmpAccessProbeResult(evidence=f"no SNMP response: {error_indication}")
    if error_status != 0:
        logger.info(
            "SNMP probe error status from %s:%s: %s at %s",
            host,
            port,
            error_status,
            error_index,
        )
        return SnmpAccessProbeResult(evidence=f"SNMP error status: {error_status}")

    values = {str(oid): value for oid, value in var_binds}
    sys_descr = _text(values.get(SYS_DESCR_OID))
    sys_object_id = values.get(SYS_OBJECT_ID_OID)
    sys_object_id_text = (
        str(sys_object_id.prettyPrint())
        if isinstance(sys_object_id, rfc1902.ObjectIdentifier)
        else None
    )
    mem_total = values.get(UCD_MEM_TOTAL_REAL_OID)
    module_name = values.get(NS_MODULE_NAME_OID)

    net_snmp = False
    signals: list[str] = []
    if sys_object_id_text == NET_SNMP_LINUX_SYS_OBJECT_ID:
        net_snmp = True
        signals.append(f"sysObjectID={NET_SNMP_LINUX_SYS_OBJECT_ID}")
    if isinstance(mem_total, (rfc1902.Integer, rfc1902.Integer32, rfc1902.Gauge32)):
        net_snmp = True
        signals.append(f"UCD-SNMP-MIB memTotalReal={mem_total.prettyPrint()}")
    if isinstance(module_name, rfc1902.OctetString) and module_name.prettyPrint():
        net_snmp = True
        signals.append("NET-SNMP-AGENT-MIB nsModuleName present")

    if sys_descr:
        signals.append(f"sysDescr={sys_descr!r}")
    return SnmpAccessProbeResult(
        answered=True,
        net_snmp=net_snmp,
        sys_descr=sys_descr,
        sys_object_id=sys_object_id_text,
        evidence="; ".join(signals),
    )
