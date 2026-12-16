"""Unit tests for the read-only Oracle XML DB TNS and HTTP header probe."""

from __future__ import annotations

import contextlib
import socket
import struct
import threading
import typing

import pytest

from agent.common import oracle_xdb_probe

_XDB_HTTP_RESPONSE = (
    b"HTTP/1.1 401 Unauthorized\r\n"
    b"MS-Author-Via: DAV\r\n"
    b"DAV: 1,2,<http://www.oracle.com/xdb/webdav/props>\r\n"
    b"Server: Oracle XML DB/Oracle Database\r\n"
    b'WWW-Authenticate: Digest realm="XDB",nonce="abc123",algorithm=MD5\r\n'
    b"Content-Length: 0\r\n\r\n"
)


def _tns_packet(pkt_type: int, body: bytes) -> bytes:
    """Build a length-prefixed TNS packet for mock listener tests."""
    return (
        struct.pack(
            "!HHBBH",
            oracle_xdb_probe.TNS_HEADER_LEN + len(body),
            0,
            pkt_type,
            0,
            0,
        )
        + body
    )


def _tns_accept() -> bytes:
    """Build a minimal 32-byte TNS ACCEPT packet."""
    return _tns_packet(oracle_xdb_probe.TNS_ACCEPT, b"\x01\x39\x08\x41" + b"\x00" * 20)


def _tns_refuse(err_code: int = 12514) -> bytes:
    """Build a TNS REFUSE packet with an Oracle error payload."""
    payload = f"(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR={err_code}))".encode("ascii")
    return _tns_packet(oracle_xdb_probe.TNS_REFUSE, b"\x22\x00\x00\x00" + payload)


def _tns_redirect(host: str, port: int) -> bytes:
    """Build a TNS REDIRECT packet pointing to (host, port)."""
    addr = f"(ADDRESS=(PROTOCOL=TCP)(HOST={host})(PORT={port}))".encode("ascii")
    body = struct.pack("!H", len(addr)) + addr + b"\x00"
    return _tns_packet(oracle_xdb_probe.TNS_REDIRECT, body)


def _recv_one_tns(conn: socket.socket) -> tuple[int, bytes] | None:
    """Read one TNS packet inside a mock listener handler."""
    header = b""
    while len(header) < 8:
        chunk = conn.recv(8 - len(header))
        if len(chunk) == 0:
            return None
        header += chunk
    pkt_len, _, pkt_type, _, _ = struct.unpack("!HHBBH", header)
    body = b""
    while len(body) < pkt_len - 8:
        chunk = conn.recv((pkt_len - 8) - len(body))
        if len(chunk) == 0:
            return None
        body += chunk
    return pkt_type, body


@contextlib.contextmanager
def _serve_tns(
    handler: typing.Callable[[socket.socket, list[bytes]], None],
) -> typing.Iterator[tuple[int, list[bytes]]]:
    """Run an ephemeral loopback TCP server using ``handler`` per connection."""
    received_http: list[bytes] = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        srv.settimeout(0.1)
        while stop.is_set() is False:
            try:
                conn, _addr = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                handler(conn, received_http)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port, received_http
    finally:
        stop.set()
        srv.close()
        thread.join(timeout=2.0)


def testOracleXdbProbe_whenTnsAcceptsCustomService_returnsObservation() -> None:
    """TNS probe keeps checking services after REFUSE and reports XDB HTTP."""

    def handler(conn: socket.socket, received_http: list[bytes]) -> None:
        pkt = _recv_one_tns(conn)
        if pkt is None:
            return
        _pkt_type, body = pkt
        if b"SERVICE_NAME=ORCLXDB" in body:
            conn.sendall(_tns_accept())
            data_pkt = _recv_one_tns(conn)
            if data_pkt is not None:
                received_http.append(data_pkt[1][2:])
                conn.sendall(oracle_xdb_probe.build_tns_data_packet(_XDB_HTTP_RESPONSE))
        else:
            conn.sendall(_tns_refuse(12514))

    with _serve_tns(handler) as (port, received_http):
        obs = oracle_xdb_probe.probe_tns("127.0.0.1", port)

    assert obs is not None
    assert obs.vector == "tns_http"
    assert obs.service_name == "ORCLXDB"
    assert obs.status_code == 401
    assert obs.server_header == "Oracle XML DB/Oracle Database"
    assert len(received_http) == 1
    assert b"GET / HTTP/1.1" in received_http[0]
    assert b"Authorization" not in received_http[0]


def testOracleXdbProbe_whenTnsRedirectsSameHostAndResends_followsSafely() -> None:
    """TNS probe handles TNS_REDIRECT on the same host and TNS_RESEND."""

    def xdb_handler(conn: socket.socket, received_http: list[bytes]) -> None:
        pkt = _recv_one_tns(conn)
        if pkt is None:
            return
        # Ask client to resend CONNECT once.
        conn.sendall(_tns_packet(oracle_xdb_probe.TNS_RESEND, b""))
        pkt2 = _recv_one_tns(conn)
        if pkt2 is None:
            return
        conn.sendall(_tns_accept())
        data_pkt = _recv_one_tns(conn)
        if data_pkt is not None:
            received_http.append(data_pkt[1][2:])
            conn.sendall(oracle_xdb_probe.build_tns_data_packet(_XDB_HTTP_RESPONSE))

    with _serve_tns(xdb_handler) as (xdb_port, received_http):

        def listener_handler(conn: socket.socket, _unused: list[bytes]) -> None:
            pkt = _recv_one_tns(conn)
            if pkt is None:
                return
            if b"SERVICE_NAME=FREEXDB" in pkt[1]:
                conn.sendall(_tns_redirect("127.0.0.1", xdb_port))
            else:
                conn.sendall(_tns_refuse())

        with _serve_tns(listener_handler) as (listener_port, _unused):
            obs = oracle_xdb_probe.probe_tns("127.0.0.1", listener_port)

    assert obs is not None
    assert obs.service_name == "FREEXDB"
    assert obs.port == listener_port
    assert len(received_http) == 1


def testOracleXdbProbe_whenTnsRedirectsToDifferentHost_rejectsRedirect() -> None:
    """TNS REDIRECT to an unrelated host is refused to prevent SSRF."""

    def handler(conn: socket.socket, _unused: list[bytes]) -> None:
        pkt = _recv_one_tns(conn)
        if pkt is not None:
            conn.sendall(_tns_redirect("192.0.2.55", 1521))

    with _serve_tns(handler) as (port, _unused):
        obs = oracle_xdb_probe.probe_tns("127.0.0.1", port, services=("FREEXDB",))

    assert obs is None


def testOracleXdbProbe_whenAllServicesRefused_returnsNone() -> None:
    """Hardened listener refusing all <DB>XDB services yields None."""

    def handler(conn: socket.socket, _unused: list[bytes]) -> None:
        pkt = _recv_one_tns(conn)
        if pkt is not None:
            conn.sendall(_tns_refuse(12516))

    with _serve_tns(handler) as (port, _unused):
        obs = oracle_xdb_probe.probe_tns("127.0.0.1", port)

    assert obs is None


def testOracleXdbProbe_whenNonTnsBannerReceived_abortsAfterFirstProbe() -> None:
    """An SSH or HTTP service stops probing after the first non-TNS reply."""
    attempts = 0

    def handler(conn: socket.socket, _unused: list[bytes]) -> None:
        nonlocal attempts
        attempts += 1
        conn.recv(1024)
        conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")

    with _serve_tns(handler) as (port, _unused):
        obs = oracle_xdb_probe.probe_tns("127.0.0.1", port)

    assert obs is None
    assert attempts == 1


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        (
            {
                "Server": "Oracle XML DB/Oracle Database",
                "WWW-Authenticate": 'Digest realm="XDB",nonce="x"',
            },
            True,
        ),
        (
            {
                "Server": "Oracle XML DB/Oracle Database",
                "DAV": "1,2,<http://www.oracle.com/xdb/webdav/props>",
            },
            True,
        ),
        (
            {
                "Server": "Oracle XML DB/Oracle Database",
            },
            False,
        ),
        (
            {
                "Server": "nginx/1.26.0",
                "WWW-Authenticate": 'Basic realm="XDB"',
            },
            False,
        ),
    ],
)
def testOracleXdbHeaders_whenInspected_validatesStrictAttribution(
    headers: dict[str, str], expected: bool
) -> None:
    """Both Oracle XML DB Server banner and an XDB secondary header are required."""
    matched, _srv, _auth, _dav = oracle_xdb_probe.is_oracle_xdb_headers(headers)
    assert matched is expected


def _build_tti_pro_reply(banner: bytes, field_version: int) -> bytes:
    """Build a synthetic TNS DATA packet carrying a TTI PRO server reply."""
    ccap = bytearray(16)
    ccap[0] = 6
    ccap[7] = field_version
    # Header + banner\0 + 2B charset + 1B flags + 2B num_elem(0) + 1B pad + 1B fdo_len(4) + 4B fdo + ccap_len + ccap
    payload = (
        b"\x01\x06\x00"
        + banner
        + b"\x00\x69\x03\x01\x00\x00\x00\x04\x00\x00\x00\x00"
        + bytes([len(ccap)])
        + bytes(ccap)
    )
    return oracle_xdb_probe.build_tns_data_packet(payload)


def testOracleXdbProbe_whenTtiProFieldVersionPresent_parsesAcrossBannerLengths() -> (
    None
):
    """TTI PRO parser extracts TNS_CCAP_FIELD_VERSION regardless of OS banner length."""
    pkt_short = _build_tti_pro_reply(b"Windows", 27)
    pkt_long = _build_tti_pro_reply(b"x86_64/Linux 2.4.xx", 28)

    assert oracle_xdb_probe.parse_tti_pro_field_version(pkt_short) == 27
    assert oracle_xdb_probe.parse_tti_pro_field_version(pkt_long) == 28


def testOracleXdbProbe_whenSqlTtiProReturns28_populatesFieldVersion() -> None:
    """TNS probe captures TNS_CCAP_FIELD_VERSION=28 from the SQL TTI PRO handshake."""

    def handler(conn: socket.socket, received_http: list[bytes]) -> None:
        pkt = _recv_one_tns(conn)
        if pkt is None:
            return
        _pkt_type, body = pkt
        if b"SERVICE_NAME=FREEXDB" in body and b"PRESENTATION=HTTP" in body:
            conn.sendall(_tns_accept())
            data_pkt = _recv_one_tns(conn)
            if data_pkt is not None:
                received_http.append(data_pkt[1][2:])
                conn.sendall(oracle_xdb_probe.build_tns_data_packet(_XDB_HTTP_RESPONSE))
        elif b"SERVICE_NAME=FREE" in body and b"PRESENTATION=HTTP" not in body:
            conn.sendall(_tns_accept())
            pro_req = _recv_one_tns(conn)
            if pro_req is not None:
                conn.sendall(_build_tti_pro_reply(b"x86_64/Linux 2.4.xx", 28))
        else:
            conn.sendall(_tns_refuse(12514))

    with _serve_tns(handler) as (port, _received_http):
        obs = oracle_xdb_probe.probe_tns("127.0.0.1", port)

    assert obs is not None
    assert obs.service_name == "FREEXDB"
    assert obs.tti_field_version == 28
