"""Shared TeamCity guest REST identity checks for defensive detections.

TeamCity exposes native server metadata to unauthenticated clients on
``/guestAuth/app/rest/server`` when guest access is enabled. The JSON document
carries a calendar release, numeric major/minor fields, a build number and
product-specific REST links; ``/guestAuth/app/rest/server/version`` returns the
same release as plain text. A detector must corroborate all of those fields
before treating the advertised release as a product identity.

This module was extracted from the CVE-2026-65906, CVE-2026-65907 and
CVE-2026-136858 detectors so the identity contract, build validation and
anonymous transport stay identical. Each detector keeps its own fixed-patch
map and reporting metadata.
"""

from __future__ import annotations

import re
import typing

import requests

from agent import definitions
from agent.utils import defensive_metadata

SERVER_PATH = "/guestAuth/app/rest/server"
VERSION_PATTERN = re.compile(
    r"(20[0-9]{2})\.(0?[1-9]|1[0-2])(?:\.(0|[1-9][0-9]{0,3}))?"
    r"(?: \(build ([1-9][0-9]{0,8})\))?"
)


def accept_teamcity(target: definitions.Target) -> bool:
    """Accept HTTP origins while excluding known vendor Cloud domains."""
    host = target.host.lower().rstrip(".")
    return (
        target.scheme in ("http", "https")
        and host != "teamcity.com"
        and host.endswith(".teamcity.com") is False
    )


def read_release(record: dict[str, object]) -> tuple[int, int, int] | None:
    """Validate native server metadata and its mutually consistent identity."""
    version = record.get("version")
    build = record.get("buildNumber")
    if isinstance(version, str) is False or isinstance(build, str) is False:
        return None
    match = VERSION_PATTERN.fullmatch(typing.cast(str, version))
    if (
        match is None
        or re.fullmatch(r"[1-9][0-9]{0,8}", typing.cast(str, build)) is None
    ):
        return None
    major, minor = int(match[1]), int(match[2])
    if match[4] is not None and match[4] != build:
        return None
    for field, expected in (("versionMajor", major), ("versionMinor", minor)):
        value = record.get(field)
        if (
            isinstance(value, int) is False
            or isinstance(value, bool) is True
            or value != expected
        ):
            return None
    prefix: str | None = None
    for field, resource in (
        ("projects", "projects"),
        ("vcsRoots", "vcs-roots"),
        ("builds", "builds"),
    ):
        link = record.get(field)
        if isinstance(link, dict) is False:
            return None
        href = typing.cast(dict[str, object], link).get("href")
        if prefix is None:
            if href == "/app/rest/projects":
                prefix = "/app/rest"
            elif href == "/guestAuth/app/rest/projects":
                prefix = "/guestAuth/app/rest"
            else:
                return None
        if href != f"{prefix}/{resource}":
            return None
    return major, minor, int(match[3] or "0")


def version_matches(
    record: dict[str, object], release: tuple[int, int, int], content: bytes | None
) -> bool:
    """Allow benign representation differences while rejecting build conflicts."""
    if content is None:
        return False
    try:
        match = VERSION_PATTERN.fullmatch(content.decode("ascii").strip())
    except UnicodeError:
        return False
    if match is None:
        return False
    corroborated = int(match[1]), int(match[2]), int(match[3] or "0")
    return corroborated == release and (
        match[4] is None or match[4] == record["buildNumber"]
    )


def read_release_evidence(
    session: requests.Session,
    target: definitions.Target,
    affected_patches: dict[tuple[int, int], int] | None = None,
) -> tuple[int, int, int] | None:
    """Read and corroborate the guest server release, or return None.

    A missing, unauthenticated, malformed, oversized or contradictory response
    is inconclusive for the caller. No credential, cookie, body or redirect is
    sent, and the private scan path is not used.

    When ``affected_patches`` is supplied, a release that is already fixed in
    its branch, or whose branch is not assessed, returns None before the
    corroboration read. Those releases cannot produce a finding, so the second
    request is reserved for releases that can.
    """
    record = defensive_metadata.read_json(
        session, target, SERVER_PATH, accept="application/json"
    )
    if record is None:
        return None
    release = read_release(record)
    if release is None:
        return None
    if affected_patches is not None:
        fixed = affected_patches.get((release[0], release[1]))
        if fixed is None or release[2] >= fixed:
            return None
    corroboration = defensive_metadata.read_bytes(
        session, target, f"{SERVER_PATH}/version"
    )
    if version_matches(record, release, corroboration) is False:
        return None
    return release
