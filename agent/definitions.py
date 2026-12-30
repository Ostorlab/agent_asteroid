"""Agent Asteroid definitions"""

import abc
import collections.abc
import dataclasses
import ssl
from typing import (
    Any,
    Protocol,
    cast,
    override,
)

import cloudscraper
import requests
import urllib3.connectionpool
from ostorlab.agent.kb import kb
from ostorlab.agent.mixins import agent_report_vulnerability_mixin as vuln_mixin
from packaging import version

from agent.exploits import common

MAX_REDIRECTS = 2
# Applied to every exploit request whose caller passes no timeout. It bounds the
# connection and each wait for data, not the total duration of the request. It must
# stay above the longest delay of the time-based exploits that rely on it (60 seconds
# plus tolerance), otherwise a vulnerable target times out and is reported as safe.
DEFAULT_REQUEST_TIMEOUT_SECONDS = 90


@dataclasses.dataclass
class Target:
    """Target with an optional input path for explicit deployment discovery.

    ``path`` retains its request/reporting semantics; ``scanned_path`` carries
    URL-asset context without changing the historical finding identity.
    """

    scheme: str
    host: str
    port: int
    path: str = "/"
    # Keep discovery context separate from the historical reporting URL.
    scanned_path: str | None = None

    @property
    def url(self) -> str:
        host = common.prepare_host(self.host)
        return f"{self.scheme}://{host}:{self.port}{self.path}"

    @property
    def origin(self) -> str:
        host = common.prepare_host(self.host)
        return f"{self.scheme}://{host}:{self.port}"


@dataclasses.dataclass
class Vulnerability:
    """Vulnerability entry with technical details, custom risk rating, DNA for unique identification and location."""

    entry: kb.Entry
    technical_detail: str
    risk_rating: vuln_mixin.RiskRating
    dna: str | None = None
    vulnerability_location: vuln_mixin.VulnerabilityLocation | None = None


@dataclasses.dataclass
class VulnerabilityMetadata:
    """Vulnerability metadata: title, description, risk"""

    title: str
    description: str
    reference: str | None = None
    risk_rating: str = "CRITICAL"
    recommendation: str = (
        "- Make sure to install the latest security patches from software vendor \n"
        "- Update to the latest software version"
    )
    short_description: str | None = None
    references: dict[str, str] = dataclasses.field(default_factory=dict)
    security_issue: bool = True
    privacy_issue: bool = False
    has_public_exploit: bool = True
    targeted_by_malware: bool = False
    targeted_by_ransomware: bool = False
    targeted_by_nation_state: bool = False
    cve_ids: list[str] = dataclasses.field(default_factory=list)

    def get_references(self) -> dict[str, str]:
        """Get complete references dict including default NVD reference."""
        if self.reference is None:
            return self.references

        refs = {
            "nvd.nist.gov": f"https://nvd.nist.gov/vuln/detail/{self.reference}",
        }
        if self.references is not None:
            refs.update(self.references)
        return refs


class _ClosableConnection(Protocol):
    """Connection object that can be closed when released by a pool."""

    def close(self) -> None: ...


class _CloseConnectionPool(urllib3.connectionpool.HTTPConnectionPool):
    """HTTP connection pool that closes each connection instead of keeping it."""

    @override
    def _put_conn(self, conn: _ClosableConnection | None) -> None:
        if conn is not None:
            conn.close()


class _CloseSSLConnectionPool(
    _CloseConnectionPool, urllib3.connectionpool.HTTPSConnectionPool
):
    """HTTPS connection pool that closes each connection instead of keeping it."""


class _CloseOnReleaseMixin:
    """Close connections released by a pool instead of queueing them."""

    def _put_conn(self, conn: _ClosableConnection | None) -> None:
        if conn is not None:
            conn.close()


def _closing_pool_classes(
    pool_classes: collections.abc.Mapping[
        str, type[urllib3.connectionpool.HTTPConnectionPool]
    ],
) -> dict[str, type[urllib3.connectionpool.HTTPConnectionPool]]:
    """Return subclasses of the given pools that close released connections."""
    return {
        scheme: cast(
            type[urllib3.connectionpool.HTTPConnectionPool],
            type(
                f"_Closing{pool_class.__name__}",
                (_CloseOnReleaseMixin, pool_class),
                {},
            ),
        )
        for scheme, pool_class in pool_classes.items()
    }


class _CloseConnectionAdapter(requests.adapters.HTTPAdapter):
    """Adapter that asks every connection to close after its response.

    The exploit sessions live for the whole process, and several code paths
    send requests that bypass the session header merge (``session.send`` with a
    self-prepared request, and direct ``session.get_adapter(url).send(...)``
    calls, as in ``defensive_http.send_anonymous`` and about twenty exploits),
    so the ``Connection: close`` on the session headers never reaches those
    requests and every distinct host keeps one idle keep-alive socket in the
    never-closed session's adapter pool forever. The adapter is the one point
    every request the session sends must pass through, so forcing the header
    here asks the server to close each response's socket whatever path prepared
    the request. A server can close the socket without echoing the
    ``Connection: close`` response header (or ignore the request header), and
    urllib3 then returns the still-open socket to the pool; its connection
    pools are replaced with ones that close the connection on release instead
    of keeping it, so the client releases the descriptor whatever the server
    answers.
    """

    def add_headers(self, request: requests.PreparedRequest, **kwargs: Any) -> None:
        request.headers["Connection"] = "close"
        super().add_headers(request, **kwargs)

    @override
    def init_poolmanager(
        self, connections: int, maxsize: int, block: bool = False, **pool_kwargs: Any
    ) -> None:
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _CloseConnectionPool,
            "https": _CloseSSLConnectionPool,
        }

    @override
    def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
        manager = super().proxy_manager_for(proxy, **proxy_kwargs)
        if proxy.lower().startswith("socks"):
            # Keep SOCKSProxyManager's tunnel-aware pools, wrapped so they still
            # close each connection on release.
            manager.pool_classes_by_scheme = _closing_pool_classes(
                manager.pool_classes_by_scheme
            )
            return manager
        manager.pool_classes_by_scheme = {
            "http": _CloseConnectionPool,
            "https": _CloseSSLConnectionPool,
        }
        return manager

    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: Any = None,
        *args: Any,
        **kwargs: Any,
    ) -> requests.Response:
        """Apply the default timeout when the caller gave none.

        Without it, a host that accepts the connection but never replies blocks
        the request forever.
        """
        if timeout is None:
            timeout = DEFAULT_REQUEST_TIMEOUT_SECONDS
        return super().send(request, stream, timeout, *args, **kwargs)


class SSLAdapter(_CloseConnectionAdapter):
    def init_poolmanager(
        self, connections: int, maxsize: int, block: bool = False, **pool_kwargs: Any
    ) -> None:
        """
        Initializes the pool manager for handling HTTPS connections.

        This method overrides the default implementation to customize the SSL context
        for HTTPS connections, specifically to disable SSL verification and hostname checking.

        Args:
            connections: Number of connection pools to cache. Passed to the parent method.
            maxsize: Maximum number of connections to save in the pool. Passed to the parent method.
            block: Whether to block when the pool is full. Passed to the parent method.
            **pool_kwargs: Keyword arguments. Passed to the parent method, after the override
            of the ssl_context parameter.
        """
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        pool_kwargs["ssl_context"] = context
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)


class HttpSession(cloudscraper.CloudScraper):  # type:ignore[no-any-unimported,misc]
    """Wrapper for the requests session class."""

    def __init__(self) -> None:
        super().__init__()
        self.max_redirects = MAX_REDIRECTS
        self.verify = False
        # Both schemes use adapters that force ``Connection: close`` on every
        # request they send. The header is set here for requests that go
        # through the session header merge, and on the adapter for the paths
        # that bypass it (``session.send`` with a self-prepared request and
        # direct ``session.get_adapter(url).send(...)`` calls), so no response
        # keeps an idle keep-alive socket in the never-closed, process-lifetime
        # exploit session's pool.
        self.mount("http://", _CloseConnectionAdapter())
        self.mount("https://", SSLAdapter())
        self.headers["Connection"] = "close"


class Exploit(abc.ABC):
    """Base Exploit"""

    metadata: VulnerabilityMetadata

    def __init__(self) -> None:
        self.session = HttpSession()

    @abc.abstractmethod
    def accept(self, target: Target) -> bool:
        """Rule: heuristically detect if a specific target is valid.

        Args:
            target: Target to verify

        Returns:
            True if the target is valid; otherwise False.
        """
        raise NotImplementedError()

    @abc.abstractmethod
    def check(self, target: Target) -> list[Vulnerability]:
        """Rule to detect specific vulnerability on a specific target.

        Args:
            target: target to scan

        Returns:
            List of identified vulnerabilities.
        """
        raise NotImplementedError()

    @property
    def __key__(self) -> str:
        """Unique key for the class, mainly useful for registering the exploits."""
        return self.__class__.__name__

    def create_vulnerability(
        self,
        target: Target,
        metadata: VulnerabilityMetadata | None = None,
    ) -> Vulnerability:
        """Creates a vulnerability instance with consistent metadata.

        Args:
            target: The target being checked
            metadata: Optional metadata variant to build the finding from.
                Defaults to ``self.metadata``; a rule that reports more than
                one weakness passes the variant that matches its evidence.

        Returns:
            Vulnerability instance with complete metadata
        """
        selected = self.metadata if metadata is None else metadata

        entry = kb.Entry(
            title=selected.title,
            risk_rating=selected.risk_rating,
            short_description=selected.short_description or selected.description,
            description=selected.description,
            references=selected.get_references(),
            recommendation=selected.recommendation,
            security_issue=selected.security_issue,
            privacy_issue=selected.privacy_issue,
            has_public_exploit=selected.has_public_exploit,
            targeted_by_malware=selected.targeted_by_malware,
            targeted_by_ransomware=selected.targeted_by_ransomware,
            targeted_by_nation_state=selected.targeted_by_nation_state,
        )

        if selected.reference is not None:
            technical_detail = (
                f"{target.url} is vulnerable to {selected.reference}, {selected.title}"
            )
        else:
            technical_detail = f"{target.url} is vulnerable to {selected.title}"
        vulnerability_location = common.build_vuln_location(target.url)
        dna = common.compute_dna(
            vulnerability_title=selected.title,
            vuln_location=vulnerability_location,
        )

        return Vulnerability(
            entry=entry,
            technical_detail=technical_detail,
            risk_rating=vuln_mixin.RiskRating[selected.risk_rating.upper()],
            vulnerability_location=vulnerability_location,
            dna=dna,
        )


@dataclasses.dataclass
class Request:
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] | None = None
    data: bytes | None = None


@dataclasses.dataclass
class VulnRange:
    min: version.Version | None
    max: version.Version | None
