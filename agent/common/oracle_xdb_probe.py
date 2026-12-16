"""Read-only Oracle XML DB (XDB) HTTP surface probe over TNS and HTTP headers.

Verifies whether Oracle XML DB's pre-authentication HTTP parser is network
reachable either through an Oracle Net Listener (`TCP/1521` via
``(PRESENTATION=HTTP)(SERVICE_NAME=<DB>XDB)``) or from standalone HTTP/HTTPS
XDB response headers.

This module sends only strictly benign unauthenticated ``GET /`` requests
without any ``Authorization`` header. It never sends the malformed quoted-colon
``Authorization`` trigger that causes an out-of-bounds write in ``qmhParseAuth``
(CVE-2026-127507). Because patched (``19.33+``, ``21c CPU465``, ``23.26.4+``)
and unpatched Oracle Database releases return identical unauthenticated XDB
headers, a positive network probe proves pre-auth XDB parser exposure only;
patch status must be verified via authenticated SQL or owner inventory.
"""

from __future__ import annotations

import collections.abc as collections_abc
import dataclasses
import ipaddress
import logging
import re
import socket
import struct
import time

logger = logging.getLogger(__name__)

TNS_DEFAULT_PORT = 1521
TNS_CONNECT = 0x01
TNS_ACCEPT = 0x02
TNS_REFUSE = 0x04
TNS_REDIRECT = 0x05
TNS_DATA = 0x06
TNS_RESEND = 0x0B

TNS_HEADER_LEN = 8
TNS_CONNECT_DATA_OFFSET = 58
TNS_VERSION = 313
TNS_COMPAT_VERSION = 300
TNS_SERVICE_OPTIONS = 0x0C41
TNS_SDU_SIZE = 8192
TNS_TDU_SIZE = 65535
TNS_NT_PROTOCOL = 0x4F98
# Setting 0x0C in both connect flag bytes bypasses NS/ANO native service
# negotiation so HTTP presentation traffic flows immediately in TNS DATA.
TNS_CONNECT_FLAG_RAW_HTTP = 0x0C

MAX_TNS_PACKET_BYTES = 16384
MAX_HTTP_HEADER_BYTES = 16384
DEFAULT_TIMEOUT_SECONDS = 3.0
DEFAULT_DEADLINE_SECONDS = 12.0
# Oracle 23.26.3 advertises TNS_CCAP_FIELD_VERSION = 27 (0x1b) in TTI PRO;
# patched Oracle 23.26.4 bumps TNS_CCAP_FIELD_VERSION to 28 (0x1c).
TNS_CCAP_FIELD_VERSION_INDEX = 7
TNS_CCAP_FIELD_VERSION_23_26_4 = 28
TTI_FUNC_PRO = 0x01

DEFAULT_XDB_SERVICES: tuple[str, ...] = (
    "FREEXDB",
    "ORCLXDB",
    "XEXDB",
    "ORCLCDBXDB",
    "CDB1XDB",
    "PRODXDB",
    "DEVXDB",
    "DBXDB",
    "TESTXDB",
)
DEFAULT_SQL_SERVICES: tuple[str, ...] = (
    "FREE",
    "ORCL",
    "XE",
    "ORCLCDB",
    "CDB1",
)

_REDIRECT_HOST_RE = re.compile(r"\(HOST=([^)]+)\)", re.IGNORECASE)
_REDIRECT_PORT_RE = re.compile(r"\(PORT=(\d+)\)", re.IGNORECASE)
_STATUS_LINE_RE = re.compile(r"^HTTP/\d\.\d\s+(\d{3})\b")


@dataclasses.dataclass(frozen=True)
class XdbHttpObservation:
    """Confirmed network reachability of the Oracle XML DB HTTP parser."""

    vector: str
    host: str
    port: int
    service_name: str | None
    status_code: int
    server_header: str
    www_authenticate: str | None
    dav_header: str | None
    tti_field_version: int | None = None


def build_tns_connect_packet(
    service_name: str, *, presentation_http: bool = True
) -> bytes:
    """Build a standard TNS CONNECT packet for HTTP presentation or SQL TTI."""
    presentation = "(PRESENTATION=HTTP)" if presentation_http is True else ""
    connect_data = (
        f"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME={service_name}){presentation}))"
    ).encode("ascii")
    total_len = TNS_CONNECT_DATA_OFFSET + len(connect_data)
    header = struct.pack("!HHBBH", total_len, 0, TNS_CONNECT, 0, 0)
    body = struct.pack(
        "!HHHHHHHHHHI2B24x",
        TNS_VERSION,
        TNS_COMPAT_VERSION,
        TNS_SERVICE_OPTIONS,
        TNS_SDU_SIZE,
        TNS_TDU_SIZE,
        TNS_NT_PROTOCOL,
        0,
        1,
        len(connect_data),
        TNS_CONNECT_DATA_OFFSET,
        0,
        TNS_CONNECT_FLAG_RAW_HTTP,
        TNS_CONNECT_FLAG_RAW_HTTP,
    )
    return header + body + connect_data


def build_tns_data_packet(payload: bytes) -> bytes:
    """Wrap application bytes in a TNS DATA (0x06) packet."""
    total_len = 10 + len(payload)
    return struct.pack("!HHBBHH", total_len, 0, TNS_DATA, 0, 0, 0) + payload


def _format_http_host(host: str, port: int) -> str:
    """Format Host header safely for IPv4, IPv6, and DNS hostnames."""
    try:
        ip = ipaddress.ip_address(host)
        if isinstance(ip, ipaddress.IPv6Address) is True:
            return f"[{host}]:{port}"
    except ValueError:
        pass
    return f"{host}:{port}"


def is_oracle_xdb_headers(
    headers: collections_abc.Mapping[str, str],
) -> tuple[bool, str, str | None, str | None]:
    """Verify Oracle XML DB identity from HTTP response headers.

    Requires ``Server`` to identify ``Oracle XML DB`` and at least one
    XDB-specific secondary header (``WWW-Authenticate`` with ``realm="XDB"``,
    ``DAV`` referencing ``oracle.com/xdb``, or ``MS-Author-Via: DAV``) so
    unrelated HTTP proxies or custom banners are not matched.
    """
    normalized = {k.lower(): v for k, v in headers.items()}
    server_header = normalized.get("server", "")
    if "oracle xml db" not in server_header.lower():
        return False, "", None, None

    www_auth = normalized.get("www-authenticate")
    dav_header = normalized.get("dav")
    ms_author = normalized.get("ms-author-via", "")

    has_xdb_realm = www_auth is not None and 'realm="xdb"' in www_auth.lower()
    has_xdb_dav = dav_header is not None and "oracle.com/xdb" in dav_header.lower()
    has_ms_dav = ms_author.strip().lower() == "dav"

    if has_xdb_realm is False and has_xdb_dav is False and has_ms_dav is False:
        return False, "", None, None

    return True, server_header, www_auth, dav_header


def parse_http_headers(raw_http: bytes) -> tuple[int, dict[str, str]] | None:
    """Parse HTTP status code and response headers from a bounded buffer."""
    header_end = raw_http.find(b"\r\n\r\n")
    if header_end == -1:
        header_block = raw_http
    else:
        header_block = raw_http[:header_end]
    text = header_block.decode("iso-8859-1", errors="replace")
    lines = text.split("\r\n")
    if len(lines) == 0:
        return None
    status_match = _STATUS_LINE_RE.match(lines[0])
    if status_match is None:
        return None
    status_code = int(status_match.group(1))
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", maxsplit=1)
        key = name.strip().lower()
        val = value.strip()
        if key in headers:
            headers[key] = f"{headers[key]}, {val}"
        else:
            headers[key] = val
    return status_code, headers


def _recv_exact(sock: socket.socket, count: int, deadline: float) -> bytes | None:
    """Receive exactly ``count`` bytes before ``deadline``."""
    buf = bytearray()
    while len(buf) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(count - len(buf))
        except OSError:
            return None
        if len(chunk) == 0:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _recv_tns_packet(sock: socket.socket, deadline: float) -> tuple[int, bytes] | None:
    """Read one length-prefixed TNS packet, rejecting oversized or non-TNS replies."""
    header = _recv_exact(sock, TNS_HEADER_LEN, deadline)
    if header is None:
        return None
    pkt_len, _checksum, pkt_type, _flags, _hdr_chk = struct.unpack("!HHBBH", header)
    if pkt_len < TNS_HEADER_LEN or pkt_len > MAX_TNS_PACKET_BYTES:
        return None
    body_len = pkt_len - TNS_HEADER_LEN
    if body_len == 0:
        return pkt_type, b""
    body = _recv_exact(sock, body_len, deadline)
    if body is None:
        return None
    return pkt_type, body


def _parse_tns_redirect(body: bytes) -> tuple[str, int] | None:
    """Extract (host, port) from a TNS REDIRECT (0x05) payload."""
    if len(body) < 2:
        return None
    # Skip 2-byte redirect data length field.
    text = body[2:].split(b"\x00", maxsplit=1)[0].decode("ascii", errors="ignore")
    host_match = _REDIRECT_HOST_RE.search(text)
    port_match = _REDIRECT_PORT_RE.search(text)
    if host_match is None or port_match is None:
        return None
    redirect_port = int(port_match.group(1))
    if redirect_port < 1 or redirect_port > 65535:
        return None
    return host_match.group(1).strip(), redirect_port


def _is_same_target_host(original_host: str, candidate_host: str) -> bool:
    """Allow TNS redirects only when they point back to the scanned target."""
    if original_host.lower() == candidate_host.lower():
        return True
    try:
        orig_addrs = {
            info[4][0]
            for info in socket.getaddrinfo(original_host, None, type=socket.SOCK_STREAM)
        }
        cand_addrs = {
            info[4][0]
            for info in socket.getaddrinfo(
                candidate_host, None, type=socket.SOCK_STREAM
            )
        }
        return len(orig_addrs & cand_addrs) > 0
    except OSError:
        return False


def _exchange_http_over_tns(
    sock: socket.socket,
    host: str,
    port: int,
    service_name: str,
    deadline: float,
) -> XdbHttpObservation | None:
    """Send one anonymous GET / over an accepted TNS HTTP presentation stream."""
    host_hdr = _format_http_host(host, port)
    http_req = (
        f"GET / HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    try:
        sock.sendall(build_tns_data_packet(http_req))
    except OSError:
        return None

    raw_http = bytearray()
    while len(raw_http) < MAX_HTTP_HEADER_BYTES:
        packet = _recv_tns_packet(sock, deadline)
        if packet is None:
            break
        pkt_type, body = packet
        if pkt_type != TNS_DATA or len(body) < 2:
            break
        raw_http.extend(body[2:])
        if b"\r\n\r\n" in raw_http:
            break

    if len(raw_http) == 0:
        return None
    parsed = parse_http_headers(bytes(raw_http[:MAX_HTTP_HEADER_BYTES]))
    if parsed is None:
        return None
    status_code, headers = parsed
    is_xdb, server_hdr, www_auth, dav_hdr = is_oracle_xdb_headers(headers)
    if is_xdb is False:
        return None
    return XdbHttpObservation(
        vector="tns_http",
        host=host,
        port=port,
        service_name=service_name,
        status_code=status_code,
        server_header=server_hdr,
        www_authenticate=www_auth,
        dav_header=dav_hdr,
    )


def _probe_tns_service(
    host: str,
    port: int,
    service_name: str,
    timeout: float,
    deadline: float,
) -> tuple[bool, XdbHttpObservation | None]:
    """Probe one <DB>XDB service name over TNS.

    Returns ``(is_tns_listener, observation)``. When ``is_tns_listener`` is
    False, the peer did not speak valid TNS so further service names should not
    be attempted.
    """
    connect_pkt = build_tns_connect_packet(service_name)
    current_host = host
    current_port = port

    for _redirect_hop in range(2):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, None
        conn_timeout = min(timeout, remaining)
        try:
            with socket.create_connection(
                (current_host, current_port), timeout=conn_timeout
            ) as sock:
                sock.settimeout(min(timeout, max(0.1, deadline - time.monotonic())))
                sock.sendall(connect_pkt)
                packet = _recv_tns_packet(sock, deadline)
                if packet is None:
                    return False, None
                pkt_type, body = packet
                if pkt_type == TNS_RESEND:
                    sock.sendall(connect_pkt)
                    packet = _recv_tns_packet(sock, deadline)
                    if packet is None:
                        return False, None
                    pkt_type, body = packet

                if pkt_type == TNS_REFUSE:
                    return True, None
                if pkt_type == TNS_ACCEPT:
                    obs = _exchange_http_over_tns(
                        sock, host, port, service_name, deadline
                    )
                    return True, obs
                if pkt_type == TNS_REDIRECT:
                    redirected = _parse_tns_redirect(body)
                    if redirected is None:
                        return True, None
                    redir_host, redir_port = redirected
                    if _is_same_target_host(host, redir_host) is False:
                        return True, None
                    current_host, current_port = redir_host, redir_port
                    continue
                return False, None
        except OSError as err:
            logger.debug(
                "TNS XDB probe failed for %s:%s (%s): %s",
                current_host,
                current_port,
                service_name,
                err,
            )
            return False, None

    return True, None


def parse_tti_pro_field_version(packet_bytes: bytes) -> int | None:
    """Extract ``TNS_CCAP_FIELD_VERSION`` from a TTI PRO (0x01) TNS DATA reply."""
    if len(packet_bytes) < 15 or packet_bytes[4] != TNS_DATA:
        return None
    payload = packet_bytes[10:]
    if len(payload) < 8 or payload[0] != TTI_FUNC_PRO:
        return None
    nul = payload.find(b"\x00", 3)
    if nul == -1 or nul + 6 >= len(payload):
        return None
    pos = nul + 1
    num_elem = int.from_bytes(payload[pos + 3 : pos + 5], "little")
    fdo_header_pos = pos + 5 + num_elem * 5
    if fdo_header_pos + 2 >= len(payload):
        return None
    fdo_len = payload[fdo_header_pos + 1]
    if fdo_len >= 255:
        return None
    ccap_pos = fdo_header_pos + 2 + fdo_len
    if ccap_pos >= len(payload):
        return None
    ccap_len = payload[ccap_pos]
    ccap_end = ccap_pos + 1 + ccap_len
    if ccap_end > len(payload) or ccap_len <= TNS_CCAP_FIELD_VERSION_INDEX:
        return None
    return payload[ccap_pos + 1 + TNS_CCAP_FIELD_VERSION_INDEX]


def _sql_service_candidates(xdb_service_name: str) -> tuple[str, ...]:
    """Build deduplicated SQL service names from an active <DB>XDB service."""
    candidates: list[str] = []
    if xdb_service_name.upper().endswith("XDB") and len(xdb_service_name) > 3:
        candidates.append(xdb_service_name[:-3])
    for default_svc in DEFAULT_SQL_SERVICES:
        if default_svc not in candidates:
            candidates.append(default_svc)
    return tuple(candidates)


def _probe_tti_field_version(
    host: str,
    port: int,
    xdb_service_name: str,
    timeout: float,
    deadline: float,
) -> int | None:
    """Query pre-auth TTI PRO over SQL TNS to read TNS_CCAP_FIELD_VERSION."""
    tti_pro_pkt = build_tns_data_packet(b"\x01\x06\x00Python\x00")
    for sql_service in _sql_service_candidates(xdb_service_name):
        if time.monotonic() >= deadline:
            break
        connect_pkt = build_tns_connect_packet(sql_service, presentation_http=False)
        current_host = host
        current_port = port
        for _redirect_hop in range(2):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                with socket.create_connection(
                    (current_host, current_port), timeout=min(timeout, remaining)
                ) as sock:
                    sock.settimeout(min(timeout, max(0.1, deadline - time.monotonic())))
                    sock.sendall(connect_pkt)
                    packet = _recv_tns_packet(sock, deadline)
                    if packet is None:
                        break
                    pkt_type, body = packet
                    if pkt_type == TNS_RESEND:
                        sock.sendall(connect_pkt)
                        packet = _recv_tns_packet(sock, deadline)
                        if packet is None:
                            break
                        pkt_type, body = packet
                    if pkt_type == TNS_REFUSE:
                        break
                    if pkt_type == TNS_REDIRECT:
                        redirected = _parse_tns_redirect(body)
                        if (
                            redirected is None
                            or _is_same_target_host(host, redirected[0]) is False
                        ):
                            break
                        current_host, current_port = redirected
                        continue
                    if pkt_type != TNS_ACCEPT:
                        return None
                    sock.sendall(tti_pro_pkt)
                    pro_pkt = _recv_tns_packet(sock, deadline)
                    if pro_pkt is None:
                        return None
                    pro_type, pro_body = pro_pkt
                    raw_tns = (
                        struct.pack(
                            "!HHBBH",
                            TNS_HEADER_LEN + len(pro_body),
                            0,
                            pro_type,
                            0,
                            0,
                        )
                        + pro_body
                    )
                    field_ver = parse_tti_pro_field_version(raw_tns)
                    if field_ver is not None:
                        return field_ver
                    break
            except OSError:
                break
    return None


def probe_tns(
    host: str,
    port: int,
    *,
    services: tuple[str, ...] = DEFAULT_XDB_SERVICES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
) -> XdbHttpObservation | None:
    """Probe an Oracle Net Listener for pre-auth XDB HTTP presentation exposure."""
    deadline = time.monotonic() + deadline_seconds
    for service_name in services:
        if time.monotonic() >= deadline:
            break
        is_tns, observation = _probe_tns_service(
            host, port, service_name, timeout, deadline
        )
        if observation is not None:
            field_ver = _probe_tti_field_version(
                host, port, service_name, timeout, deadline
            )
            return dataclasses.replace(observation, tti_field_version=field_ver)
        if is_tns is False:
            break
    return None
