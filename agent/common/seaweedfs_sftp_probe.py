"""Read-only probe for the SeaweedFS SFTP empty-password authentication bypass.

SeaweedFS' SFTP server (``weed sftp``, ``weed server -sftp`` and
``weed filer -sftp``) compares the stored and supplied password with
``subtle.ConstantTimeCompare``.  Two zero-length slices compare equal, so a
user provisioned for public-key authentication only (an empty stored password)
authenticates with a zero-length password whenever ``password`` is one of the
enabled authentication methods.  ``password`` is in the default
``-sftp.authMethods`` list.

The probe is deliberately narrow and read-only:

* it runs only after the SSH banner has identified the SeaweedFS SFTP server
  (``SSH-2.0-SeaweedFS-SFTP``), so it never sends credentials to an arbitrary
  SSH service;
* it sends at most one empty-password attempt per candidate account and closes
  the transport as soon as authentication succeeds, without opening a channel,
  reading a file or changing state;
* when an empty password is accepted it sends one short random control
  password for the same account on a fresh connection.  A finding requires the
  control to be rejected, so a service that accepts any credential is not
  misreported.

The candidate list is a bounded guess at the account names operators commonly
give an SFTP-only user.  A deployment with an unpredictable account name is a
false negative, not a clean negative; the detector cannot enumerate accounts.
"""

from __future__ import annotations

import dataclasses
import functools
import logging
import secrets
import socket
import string

import paramiko

logger = logging.getLogger(__name__)

SEAWEEDFS_SFTP_BANNER = "SSH-2.0-SeaweedFS-SFTP"
DEFAULT_TIMEOUT_SECONDS = 5.0
BANNER_SIZE = 256
CONTROL_PASSWORD_LENGTH = 16

# Account names an operator commonly gives an SFTP-only (key-only) user.  The
# probe stops at the first account that accepts an empty password.
DEFAULT_CANDIDATE_USERNAMES = (
    "sftp",
    "seaweedfs",
    "weed",
    "filer",
    "admin",
    "user",
    "root",
    "backup",
    "readonly",
    "read",
    "write",
    "upload",
    "download",
    "guest",
    "anonymous",
    "test",
)


@dataclasses.dataclass
class ProbeResult:
    """Outcome of the empty-password probe against one target."""

    vulnerable: bool
    username: str | None = None
    control_rejected: bool = False
    empty_accepted: bool = False
    detail: str | None = None
    inconclusive: bool = False


@functools.lru_cache(maxsize=2048)
def _read_banner_uncached(host: str, port: int, timeout: float) -> str:
    """Read the SSH identification string once per target.

    Exceptions propagate so ``lru_cache`` never stores a failure; only a
    successful banner is reused by ``accept`` and ``check``.
    """
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        # TCP is a byte stream: one recv() can return only part of the
        # identification string.  Read until the CR/LF line terminator, the
        # size budget or EOF, so a split banner is not truncated and does not
        # turn a real SeaweedFS target into a false negative.
        buffer = bytearray()
        while len(buffer) < BANNER_SIZE:
            chunk = sock.recv(BANNER_SIZE - len(buffer))
            if not chunk:
                break
            buffer.extend(chunk)
            if b"\n" in buffer:
                break
        return bytes(buffer).decode(errors="ignore").strip()


def read_banner(host: str, port: int, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> str:
    """Read the SSH identification string, reusing a recent successful read.

    ``accept`` and ``check`` run back to back for the same target.  The cache
    keeps that path to one banner exchange while a direct ``check`` still reads
    the banner itself.  A failed read raises inside the cached function, so it
    is never stored and cannot evict another target's successful read.
    """
    try:
        return _read_banner_uncached(host, port, timeout)
    except (TimeoutError, OSError) as error:
        logger.debug("Could not read SSH banner from %s:%s: %s", host, port, error)
        return ""


def is_seaweedfs_sftp_banner(banner: str) -> bool:
    """Return True only for the SeaweedFS SFTP server identification string."""
    return banner.startswith(SEAWEEDFS_SFTP_BANNER)


def _random_password(length: int = CONTROL_PASSWORD_LENGTH) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _open_transport(host: str, port: int, timeout: float) -> paramiko.Transport | None:
    """Open an SSH transport and return it, or None when the server is unreachable."""
    transport: paramiko.Transport | None = None
    try:
        transport = paramiko.Transport((host, port))
        transport.banner_timeout = timeout
        transport.auth_timeout = timeout
        transport.start_client(timeout=timeout)
    except (paramiko.SSHException, OSError, EOFError) as error:
        logger.debug("SSH transport to %s:%s failed: %s", host, port, error)
        if transport is not None:
            transport.close()
        return None
    return transport


def _auth_once(transport: paramiko.Transport, username: str, password: str) -> bool:
    """One password attempt; True only on success, False on a rejected password.

    Any other transport error propagates so the caller can treat the probe as
    inconclusive.
    """
    try:
        transport.auth_password(username, password)
        return bool(transport.is_authenticated())
    except paramiko.AuthenticationException:
        return False


def _close(transport: paramiko.Transport | None) -> None:
    if transport is None:
        return
    try:
        transport.close()
    except (paramiko.SSHException, OSError, EOFError):
        pass


def _control_rejected(
    host: str, port: int, username: str, timeout: float
) -> bool | None:
    """Return True when a short random password is rejected, None when inconclusive.

    A server that accepts the control accepts arbitrary credentials and is not
    evidence of the SeaweedFS empty-password bug.
    """
    transport = _open_transport(host, port, timeout)
    if transport is None:
        return None
    try:
        accepted = _auth_once(transport, username, _random_password())
        return not accepted
    except (paramiko.SSHException, OSError, EOFError):
        return None
    finally:
        _close(transport)


def confirm_empty_password_auth(
    host: str,
    port: int,
    usernames: tuple[str, ...] = DEFAULT_CANDIDATE_USERNAMES,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> ProbeResult:
    """Confirm that the target accepts an empty SFTP password for a known account.

    The caller must already have established that the target speaks the
    SeaweedFS SFTP protocol; this function does not verify the banner itself so
    a unit test can exercise the differential logic directly.
    """
    for username in usernames:
        transport = _open_transport(host, port, timeout)
        if transport is None:
            # A transport-open failure is host-level: the same host, port and
            # timeout fail identically for every candidate, so stop rather
            # than spend the remaining budget on the same failure.
            return ProbeResult(vulnerable=False, inconclusive=True)
        try:
            accepted = _auth_once(transport, username, "")
        except (paramiko.SSHException, OSError, EOFError):
            return ProbeResult(vulnerable=False, inconclusive=True)
        finally:
            _close(transport)

        if accepted is False:
            continue

        control = _control_rejected(host, port, username, timeout)
        if control is None:
            logger.debug("Control check inconclusive for %s; stopping.", username)
            return ProbeResult(vulnerable=False, inconclusive=True)
        if control is False:
            logger.debug("Control password also accepted for %s; discarding.", username)
            continue

        detail = (
            f"Account '{username}' accepted a zero-length password while the "
            "same account rejected a short random control password on a fresh "
            "connection, confirming the empty-password authentication bypass."
        )
        return ProbeResult(
            vulnerable=True,
            username=username,
            control_rejected=True,
            empty_accepted=True,
            detail=detail,
        )

    return ProbeResult(vulnerable=False, inconclusive=False)
