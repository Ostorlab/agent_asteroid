"""Bounded anonymous metadata reads shared by defensive HTTP detectors."""

from __future__ import annotations

import json
import time
import typing

import requests

from agent import definitions
from agent.exploits import defensive_http

MAX_RESPONSE_BYTES = 256 * 1024
TIMEOUT_SECONDS = 5


def _deadline_timeout(deadline: float | None) -> float | None:
    """Return the per-request timeout, or None when an optional deadline expired."""
    if deadline is None:
        return float(TIMEOUT_SECONDS)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    return min(float(TIMEOUT_SECONDS), remaining)


def _deadline_expired(deadline: float | None) -> bool:
    """Return True when an optional shared deadline has been reached."""
    return deadline is not None and time.monotonic() >= deadline


def read_bytes(
    session: requests.Session,
    target: definitions.Target,
    path: str,
    *,
    accept: str | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    deadline: float | None = None,
) -> bytes | None:
    """Read one same-origin metadata resource without credentials or redirects.

    ``deadline`` is an optional ``time.monotonic()`` instant shared across
    sequential reads; each socket timeout and incremental read stops at it.
    """
    if target.scheme not in ("http", "https"):
        return None
    timeout = _deadline_timeout(deadline)
    if timeout is None:
        return None
    try:
        with defensive_http.send_anonymous(
            session,
            "GET",
            f"{target.origin}{path}",
            timeout=timeout,
            headers={"Accept": accept} if accept is not None else None,
        ) as response:
            if response.status_code != 200 or len(response.history) != 0:
                return None
            content = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                if _deadline_expired(deadline):
                    return None
                if len(content) + len(chunk) > max_response_bytes:
                    return None
                content.extend(chunk)
            return bytes(content)
    except requests.exceptions.RequestException:
        return None


def read_prefix(
    session: requests.Session,
    target: definitions.Target,
    path: str,
    *,
    accept: str | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    deadline: float | None = None,
) -> bytes | None:
    """Read up to max_response_bytes of a resource, keeping the prefix on overflow.

    Unlike read_bytes, an oversized response yields its capped prefix instead of
    None, so a fingerprint carried in the page head still matches on large pages.
    """
    if target.scheme not in ("http", "https"):
        return None
    timeout = _deadline_timeout(deadline)
    if timeout is None:
        return None
    try:
        with defensive_http.send_anonymous(
            session,
            "GET",
            f"{target.origin}{path}",
            timeout=timeout,
            headers={"Accept": accept} if accept is not None else None,
        ) as response:
            if response.status_code != 200 or len(response.history) != 0:
                return None
            content = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                if _deadline_expired(deadline):
                    return None
                content.extend(chunk)
                if len(content) >= max_response_bytes:
                    break
            return bytes(content[:max_response_bytes])
    except requests.exceptions.RequestException:
        return None


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject contradictory duplicate fields at every JSON nesting level."""
    record: dict[str, object] = {}
    for key, value in pairs:
        if key in record:
            raise ValueError("Duplicate metadata key")
        record[key] = value
    return record


def decode_json(content: bytes) -> object | None:
    """Decode bounded JSON bytes, returning any JSON value or None when invalid.

    Duplicate keys at every JSON nesting level are rejected.
    """
    try:
        return typing.cast(
            object, json.loads(content, object_pairs_hook=_unique_object)
        )
    except (ValueError, UnicodeError, RecursionError):
        return None


def read_json(
    session: requests.Session,
    target: definitions.Target,
    path: str,
    *,
    accept: str | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    deadline: float | None = None,
) -> dict[str, object] | None:
    """Decode bounded JSON metadata, treating malformed responses as inconclusive."""
    content = read_bytes(
        session,
        target,
        path,
        accept=accept,
        max_response_bytes=max_response_bytes,
        deadline=deadline,
    )
    if content is None:
        return None
    record = decode_json(content)
    if isinstance(record, dict) is True:
        return typing.cast(dict[str, object], record)
    return None
