"""Unit tests for definitions module."""

import contextlib
import datetime
import ipaddress
import os
import pathlib
import socketserver
import ssl
import threading
from collections.abc import Generator
from typing import Self
from unittest import mock

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import (
    hashes,
    serialization,
)
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from ostorlab.agent.mixins import agent_report_vulnerability_mixin
from pytest_mock import plugin
from urllib3 import connectionpool

from agent import definitions
from agent.exploits import cve_2014_7169, cve_2018_14558


class _KeepAliveHandler(socketserver.BaseRequestHandler):
    """Minimal HTTP/1.1 handler that keeps the connection alive unless asked to close."""

    def handle(self) -> None:
        request = b""
        while b"\r\n\r\n" not in request:
            chunk = self.request.recv(4096)
            if chunk == b"":
                return
            request += chunk
        body = b"ok"
        if b"Connection: close" in request:
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: 2\r\n"
                b"Connection: close\r\n\r\n" + body
            )
        else:
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: 2\r\n"
                b"Connection: keep-alive\r\n\r\n" + body
            )
        try:
            self.request.sendall(response)
        except OSError:
            pass


class _SilentCloseHandler(socketserver.BaseRequestHandler):
    """HTTP/1.1 handler that closes after the response without a Connection header."""

    def handle(self) -> None:
        request = b""
        while b"\r\n\r\n" not in request:
            chunk = self.request.recv(4096)
            if chunk == b"":
                return
            request += chunk
        try:
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        except OSError:
            pass


class _HttpTestServer:
    """A thread that serves HTTP/1.1 responses on an ephemeral port."""

    def __init__(
        self,
        handler: type[socketserver.BaseRequestHandler] = _KeepAliveHandler,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
        self._server.daemon_threads = True
        if ssl_context is not None:
            self._server.socket = ssl_context.wrap_socket(
                self._server.socket, server_side=True
            )
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def _open_socket_fd_count() -> int:
    """Count the file descriptors pointing at sockets, via /proc/self/fd (Linux only)."""
    count = 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            continue
        if target.startswith("socket:"):
            count += 1
    return count


def _tls_context(tmp_path: pathlib.Path) -> ssl.SSLContext:
    """Build a server TLS context with a throwaway certificate for 127.0.0.1."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    return context


@pytest.fixture()
def keep_alive_servers() -> Generator[list[_HttpTestServer], None, None]:
    """Three live keep-alive servers, so a session can hold a socket to several hosts."""
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(_HttpTestServer()) for _ in range(3)]
        yield servers


@pytest.fixture()
def silent_close_servers() -> Generator[list[_HttpTestServer], None, None]:
    """Three servers that close after responding without a Connection header."""
    with contextlib.ExitStack() as stack:
        servers = [
            stack.enter_context(_HttpTestServer(_SilentCloseHandler)) for _ in range(3)
        ]
        yield servers


@pytest.fixture()
def silent_close_tls_servers(
    tmp_path: pathlib.Path,
) -> Generator[list[_HttpTestServer], None, None]:
    """Three TLS servers that close after responding without a Connection header."""
    context = _tls_context(tmp_path)
    with contextlib.ExitStack() as stack:
        servers = [
            stack.enter_context(_HttpTestServer(_SilentCloseHandler, context))
            for _ in range(3)
        ]
        yield servers


def testHttpSession_whenContactingManyHosts_doesNotLeakFileDescriptors(
    keep_alive_servers: list[_HttpTestServer],
) -> None:
    """Sessions that live for the process must not pile up keep-alive sockets.

    Regression for os-43286 (and the 36 tickets sharing its root cause): the exploit
    sessions are created once and kept for the whole process, and before this fix each
    distinct host one of them contacted held an idle keep-alive socket open forever,
    exhausting the 1024 file descriptors. With the ``Connection: close`` header, every
    response releases its socket, so many sessions against many hosts must not grow the
    open-socket count.
    """
    if os.path.exists("/proc/self/fd") is False:
        pytest.skip("open-fd counting needs /proc/self/fd")

    session_count = 40
    baseline = _open_socket_fd_count()
    sessions: list[definitions.HttpSession] = []
    try:
        for _ in range(session_count):
            session = definitions.HttpSession()
            sessions.append(session)
            for server in keep_alive_servers:
                session.get(f"http://127.0.0.1:{server.port}/", timeout=5)
        # The exploit sessions are never closed in the agent, so count while they
        # are still alive: that is where the keep-alive sockets would be retained.
        held = _open_socket_fd_count() - baseline
    finally:
        for session in sessions:
            session.close()

    # A handful of transient sockets (e.g. the server listeners) can show up; anything
    # near session_count * host_count means the keep-alive sockets were retained.
    assert held < session_count


def testHttpSession_whenRequestBypassesHeaderMerge_doesNotLeakFileDescriptors(
    keep_alive_servers: list[_HttpTestServer],
) -> None:
    """Requests sent outside the session header merge must still release sockets.

    Regression for the residual os-43286 leak that kept recording after PR #678
    and #721: requests prepared with ``requests.Request(...).prepare()`` and sent
    through ``session.send`` or ``session.get_adapter(url).send(...)`` bypass the
    session header merge, so the ``Connection: close`` on ``HttpSession.headers``
    never reaches the wire, and every distinct host keeps one idle keep-alive
    socket in the never-closed process-lifetime session's adapter pool forever.
    The adapters mounted by ``HttpSession`` now force the header on every
    request they send, whatever path prepared it.
    """
    if os.path.exists("/proc/self/fd") is False:
        pytest.skip("open-fd counting needs /proc/self/fd")

    session_count = 40
    baseline = _open_socket_fd_count()
    sessions: list[definitions.HttpSession] = []
    try:
        for _ in range(session_count):
            session = definitions.HttpSession()
            sessions.append(session)
            for server in keep_alive_servers:
                url = f"http://127.0.0.1:{server.port}/"
                # ``send_anonymous`` (defensive_http) hands the adapter a request
                # it prepared itself; ``session.send`` and a direct adapter send
                # are the other bypass paths (e.g. cve_2024_9634, cve_2014_0780,
                # aio_sandbox_gateway). All must carry ``Connection: close``.
                prepared = requests.Request("GET", url).prepare()
                with session.send(prepared, timeout=5):
                    pass
                adapter_prepared = requests.Request("GET", url).prepare()
                response = session.get_adapter(url).send(
                    adapter_prepared,
                    timeout=5,
                    stream=True,
                    verify=False,
                    cert=None,
                )
                list(response.iter_content(chunk_size=8192))
                response.close()
        # The exploit sessions are never closed in the agent, so count while they
        # are still alive: that is where the keep-alive sockets would be retained.
        held = _open_socket_fd_count() - baseline
    finally:
        for session in sessions:
            session.close()

    assert held < session_count


def testHttpSession_whenServerOmitsCloseHeader_doesNotLeakFileDescriptors(
    silent_close_servers: list[_HttpTestServer],
) -> None:
    """A server that closes without echoing Connection: close must not pin client descriptors.

    Regression for the residual os-43286 leak that kept recording after PR #754: the
    request carries Connection: close, so a compliant peer closes its socket, but
    when the response omits the Connection: close header urllib3 treats the connection
    as keep-alive and returns the still-open client socket to the never-closed exploit
    session's pool. Servers closing without echoing the header left sockets pinned in
    each exploit session, exhausting the 1024 file descriptors on the next
    HttpSession() constructor. The adapter's pools now close the connection on
    release, so the held socket count must stay flat.
    """
    if os.path.exists("/proc/self/fd") is False:
        pytest.skip("open-fd counting needs /proc/self/fd")

    session_count = 40
    baseline = _open_socket_fd_count()
    sessions: list[definitions.HttpSession] = []
    try:
        for _ in range(session_count):
            session = definitions.HttpSession()
            sessions.append(session)
            for server in silent_close_servers:
                session.get(f"http://127.0.0.1:{server.port}/", timeout=5)
        held = _open_socket_fd_count() - baseline
    finally:
        for session in sessions:
            session.close()

    assert held < session_count


def testHttpSession_whenHttpsServerOmitsCloseHeader_doesNotLeakFileDescriptors(
    silent_close_tls_servers: list[_HttpTestServer],
) -> None:
    """The HTTPS adapter's closing pool releases descriptors when the header is omitted."""
    if os.path.exists("/proc/self/fd") is False:
        pytest.skip("open-fd counting needs /proc/self/fd")

    session_count = 40
    baseline = _open_socket_fd_count()
    sessions: list[definitions.HttpSession] = []
    try:
        for _ in range(session_count):
            session = definitions.HttpSession()
            sessions.append(session)
            for server in silent_close_tls_servers:
                session.get(f"https://127.0.0.1:{server.port}/", timeout=5)
        held = _open_socket_fd_count() - baseline
    finally:
        for session in sessions:
            session.close()

    assert held < session_count


def testCreateVulnerability_whenBasicMetadata_createsCorrectVulnerability() -> None:
    """Test creation of vulnerability with basic metadata."""

    class TestExploit(definitions.Exploit):
        """Test exploit class."""

        metadata = definitions.VulnerabilityMetadata(
            title="Test Vulnerability",
            description="Test Description",
            reference="CVE-2024-1234",
            risk_rating="HIGH",
        )

        def accept(self, target: definitions.Target) -> bool:
            return True

        def check(self, target: definitions.Target) -> list[definitions.Vulnerability]:
            return []

    target = definitions.Target(scheme="https", host="example.com", port=443)
    exploit = TestExploit()
    vulnerability = exploit.create_vulnerability(target)

    assert vulnerability.entry.title == "Test Vulnerability"
    assert vulnerability.entry.risk_rating == "HIGH"
    assert vulnerability.entry.description == "Test Description"
    assert vulnerability.entry.references == {
        "nvd.nist.gov": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"
    }
    assert vulnerability.entry.recommendation == (
        "- Make sure to install the latest security patches from software vendor \n"
        "- Update to the latest software version"
    )
    assert vulnerability.technical_detail == (
        "https://example.com:443/ is vulnerable to CVE-2024-1234, Test Vulnerability"
    )
    assert vulnerability.risk_rating == agent_report_vulnerability_mixin.RiskRating.HIGH


def testCreateVulnerability_whenMetadataVariant_usesTheVariant() -> None:
    """A rule can build a finding from a metadata variant it passes in."""

    class TestExploit(definitions.Exploit):
        """Test exploit class."""

        metadata = definitions.VulnerabilityMetadata(
            title="Base Vulnerability",
            description="Base Description",
            reference="CVE-2024-1234",
            risk_rating="CRITICAL",
        )

        def accept(self, target: definitions.Target) -> bool:
            return True

        def check(self, target: definitions.Target) -> list[definitions.Vulnerability]:
            return []

    variant = definitions.VulnerabilityMetadata(
        title="Variant Vulnerability",
        description="Variant Description",
        reference="CVE-2024-5678",
        risk_rating="MEDIUM",
    )
    target = definitions.Target(scheme="https", host="example.com", port=443)
    exploit = TestExploit()
    vulnerability = exploit.create_vulnerability(target, metadata=variant)

    assert vulnerability.entry.title == "Variant Vulnerability"
    assert vulnerability.entry.risk_rating == "MEDIUM"
    assert vulnerability.entry.description == "Variant Description"
    assert (
        vulnerability.risk_rating == agent_report_vulnerability_mixin.RiskRating.MEDIUM
    )
    assert vulnerability.technical_detail == (
        "https://example.com:443/ is vulnerable to CVE-2024-5678, Variant Vulnerability"
    )


def testCreateVulnerability_whenCustomReferences_includesAllReferences() -> None:
    """Test creation of vulnerability with custom references."""

    class TestExploit(definitions.Exploit):
        """Test exploit class."""

        metadata = definitions.VulnerabilityMetadata(
            title="Test Vulnerability",
            description="Test Description",
            reference="CVE-2024-1234",
            risk_rating="HIGH",
            references={"extra-ref": "https://example.com/ref"},
        )

        def accept(self, target: definitions.Target) -> bool:
            return True

        def check(self, target: definitions.Target) -> list[definitions.Vulnerability]:
            return []

    target = definitions.Target(scheme="https", host="example.com", port=443)
    exploit = TestExploit()
    vulnerability = exploit.create_vulnerability(target)

    assert vulnerability.entry.references == {
        "nvd.nist.gov": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
        "extra-ref": "https://example.com/ref",
    }


def testCreateVulnerability_whenAllMetadataFields_setsAllFields() -> None:
    """Test creation of vulnerability with all metadata fields."""

    class TestExploit(definitions.Exploit):
        """Test exploit class."""

        metadata = definitions.VulnerabilityMetadata(
            title="Test Vulnerability",
            description="Test Description",
            short_description="Short Description",
            reference="CVE-2024-1234",
            risk_rating="CRITICAL",
            recommendation="Custom Recommendation",
            security_issue=True,
            privacy_issue=True,
            has_public_exploit=True,
            targeted_by_malware=True,
            targeted_by_ransomware=True,
            targeted_by_nation_state=True,
        )

        def accept(self, target: definitions.Target) -> bool:
            return True

        def check(self, target: definitions.Target) -> list[definitions.Vulnerability]:
            return []

    target = definitions.Target(scheme="https", host="example.com", port=443)
    exploit = TestExploit()
    vulnerability = exploit.create_vulnerability(target)

    assert vulnerability.entry.title == "Test Vulnerability"
    assert vulnerability.entry.risk_rating == "CRITICAL"
    assert vulnerability.entry.description == "Test Description"
    assert vulnerability.entry.short_description == "Short Description"
    assert vulnerability.entry.recommendation == "Custom Recommendation"
    assert vulnerability.entry.references == {
        "nvd.nist.gov": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"
    }
    assert vulnerability.entry.security_issue is True
    assert vulnerability.entry.privacy_issue is True
    assert vulnerability.entry.has_public_exploit is True
    assert vulnerability.entry.targeted_by_malware is True
    assert vulnerability.entry.targeted_by_ransomware is True
    assert vulnerability.entry.targeted_by_nation_state is True


def _spy_transport_timeout(mocker: plugin.MockerFixture) -> mock.MagicMock:
    """Spy on the pool manager call that receives the timeout put on the socket."""
    return mocker.spy(connectionpool.HTTPConnectionPool, "urlopen")


def testHttpSession_whenNoTimeoutGiven_appliesDefaultTimeout(
    keep_alive_servers: list[_HttpTestServer],
    mocker: plugin.MockerFixture,
) -> None:
    """Every way of sending a request must be bounded when no timeout is given."""
    urlopen_spy = _spy_transport_timeout(mocker)
    session = definitions.HttpSession()
    url = f"http://127.0.0.1:{keep_alive_servers[0].port}/"

    session.get(url)
    session.get(url, timeout=None)
    session.send(requests.Request("GET", url).prepare())
    session.get_adapter(url).send(requests.Request("GET", url).prepare())

    timeouts = [call.kwargs["timeout"] for call in urlopen_spy.call_args_list]
    assert len(timeouts) == 4
    assert all(
        timeout.connect_timeout == definitions.DEFAULT_REQUEST_TIMEOUT_SECONDS
        and timeout.read_timeout == definitions.DEFAULT_REQUEST_TIMEOUT_SECONDS
        for timeout in timeouts
    )


def testHttpSession_whenTimeoutGiven_preservesCallerTimeout(
    keep_alive_servers: list[_HttpTestServer],
    mocker: plugin.MockerFixture,
) -> None:
    """A caller timeout is kept, whether passed by keyword or by position."""
    urlopen_spy = _spy_transport_timeout(mocker)
    session = definitions.HttpSession()
    url = f"http://127.0.0.1:{keep_alive_servers[0].port}/"

    session.get(url, timeout=7)
    session.request("GET", url, None, None, None, None, None, None, 7)
    session.get_adapter(url).send(requests.Request("GET", url).prepare(), False, 7)

    timeouts = [call.kwargs["timeout"] for call in urlopen_spy.call_args_list]
    assert [timeout.read_timeout for timeout in timeouts] == [7, 7, 7]


@pytest.mark.parametrize(
    "longest_delay",
    [
        max(cve_2014_7169.DELAYS) + cve_2014_7169.MAX_DELAY_DIFFERENCE,
        max(cve_2018_14558.DELAYS) + cve_2018_14558.MAX_DELAY_DIFFERENCE,
    ],
)
def testDefaultRequestTimeout_whenExploitIsTimeBased_exceedsItsLongestDelay(
    longest_delay: int,
) -> None:
    """These exploits pass no timeout: a shorter default would hide a vulnerable target."""
    assert definitions.DEFAULT_REQUEST_TIMEOUT_SECONDS > longest_delay
