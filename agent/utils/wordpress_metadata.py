"""Bounded public WordPress identity and advertised distribution metadata.

A readme Stable tag is not the installed plugin PHP Version. These helpers never
establish activation, deployed code, patch status, or exploitability.
"""

from __future__ import annotations

import re
import time
import typing
import uuid
from urllib import parse

import requests

from agent import definitions
from agent.exploits import defensive_http
from agent.utils import defensive_metadata
from agent.utils import inventory_definitions as inventory_types

_ASCII_SPACE = " \t\r\n\v\f"
_VERSION = re.compile(
    rf"{inventory_types.VERSION_COMPONENT}(?:\.{inventory_types.VERSION_COMPONENT}){{0,3}}"
)
_DOCUMENT_HTML = re.compile(
    r"<\s*(?:!doctype|/?(?:html|head|body)(?:\s|>))", re.IGNORECASE
)
_CHANGELOG_HEADING = re.compile(r"=+[ \t]*change[ \t]*log[ \t]*=+", re.IGNORECASE)
# A WooCommerce REST index can exceed the generic 256 KiB metadata cap (a live
# store measured about 1.3 MiB), which silently disabled every readme-family check.
MAX_INDEX_BYTES = 2 * 1024 * 1024
# Bound candidate deployment prefixes probed for the WordPress REST index.
MAX_INDEX_BASES = 4

# Standard readme fields plus plugin/WooCommerce/BuddyPress fields observed in
# the verified vendor readmes. Any prose, heading or unknown field ends the
# initial metadata block; later Stable tags remain ambiguous and are rejected.
_METADATA_FIELDS = frozenset(
    {
        "contributors",
        "tags",
        "donate link",
        "donate",
        "requires at least",
        "minimum version",
        "tested up to",
        "requires php",
        "text domain",
        "domain path",
        "requires plugins",
        "stable tag",
        "license",
        "license uri",
        "plugin name",
        "plugin uri",
        "plugin link",
        "author uri",
        "author",
        "wc requires at least",
        "wc tested up to",
        "buddypress",
        "version",
    }
)


def parse_release(value: object) -> tuple[int, ...] | None:
    """Compare one to four canonical numeric components by padding, never truncating."""
    if isinstance(value, str) is False:
        return None
    text = typing.cast(str, value)
    if _VERSION.fullmatch(text) is None:
        return None
    parts = tuple(int(part) for part in text.split("."))
    return parts + (0,) * (4 - len(parts))


def _decode_readme_text(content: bytes) -> str | None:
    """Decode a static metadata document, rejecting HTML and control bytes."""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeError:
        return None
    if (
        _DOCUMENT_HTML.search(text) is not None
        or any(ord(char) < 32 and char not in "\t\r\n" for char in text) is True
    ):
        return None
    return text


def parse_readme(
    content: bytes,
    headings: tuple[str, ...],
    allow_section_headings: bool = False,
) -> str | None:
    """Read a single Stable tag from the exact plugin's initial metadata header.

    The first line may be a ``=== Plugin Name ===`` heading or the plain plugin
    name; both are matched exactly against ``headings``. Some plugin readmes use
    ``=== Section ===`` sub-headings in their body. The default rejects them
    because a second plugin heading is ambiguous; a profile that has verified
    that shape opts in with ``allow_section_headings`` while the exact first-line
    name and the single initial Stable tag stay required. A ``=+ Change Log =+``
    heading is exempt from that gate because it is not a second plugin identity
    heading and is read separately by ``parse_changelog_release``.
    """
    text = _decode_readme_text(content)
    if text is None:
        return None
    lines = [
        line.strip(_ASCII_SPACE)
        for line in text.splitlines()
        if line.strip(_ASCII_SPACE) != ""
    ]
    if len(lines) == 0:
        return None
    heading = re.fullmatch(r"===[ \t]+(.+?)[ \t]+===", lines[0])
    if heading is not None:
        identity_name = heading.group(1)
    else:
        # Some WordPress.org readmes open with the plugin name as a plain
        # first line instead of a ``=== Plugin Name ===`` heading. The exact
        # name match below is unchanged, so prose, metadata or a lookalike
        # first line cannot satisfy the identity gate.
        identity_name = lines[0]
    if identity_name not in headings:
        return None
    if (
        allow_section_headings is False
        and any(
            re.fullmatch(r"===[ \t]+.+?[ \t]+===", line) is not None
            and _CHANGELOG_HEADING.fullmatch(line) is None
            for line in lines[1:]
        )
        is True
    ):
        return None
    stable_tags: list[str] = []
    explicit_versions: list[str] = []
    in_header = True
    for line in lines[1:]:
        if re.match(r"stable[ \t]+tag\b", line, re.IGNORECASE) is not None:
            match = re.fullmatch(
                r"Stable[ \t]+tag[ \t]*:[ \t]*(.*)", line, re.IGNORECASE
            )
            if in_header is False or match is None:
                return None
            stable_tags.append(match.group(1))
        if (
            in_header is True
            and re.match(r"version\b", line, re.IGNORECASE) is not None
        ):
            match = re.fullmatch(r"Version[ \t]*:[ \t]*(.*)", line, re.IGNORECASE)
            if match is None:
                return None
            explicit_versions.append(match.group(1))
        field_name, separator, _ = line.partition(":")
        field = re.sub(r"[ \t]+", " ", field_name.strip(_ASCII_SPACE).casefold())
        if separator != ":" or field not in _METADATA_FIELDS:
            in_header = False
    if len(stable_tags) != 1 or len(explicit_versions) > 1:
        return None
    release = parse_release(stable_tags[0])
    if release is None:
        return None
    if len(explicit_versions) == 1 and parse_release(explicit_versions[0]) != release:
        return None
    return stable_tags[0]


_CHANGELOG_ENTRY = re.compile(
    r"=[ \t]*(?P<version>[0-9]+(?:\.[0-9]+){0,3})[ \t]*"
    r"(?:\([0-9]{4}-[0-9]{2}-[0-9]{2}\)[ \t]*)?="
)


def parse_changelog_release(content: bytes) -> str | None:
    """Read the first versioned entry of a plugin readme's changelog section.

    Some distributed readmes carry a stale ``Stable tag`` while the changelog
    still names the release actually shipped in the tag (Forminator 1.56.1 and
    1.56.2 both advertise ``Stable tag: 1.56.0``). The first non-empty line
    after a case-insensitive full-line ``=+ Change Log =+`` heading (one or more
    ``=`` on each side) must be a canonical versioned entry, either
    ``= 1.2.3 (date) =`` or ``= 1.2.3 =``. An unreleased, prose, beta, or
    otherwise non-canonical first entry is inconclusive rather than skipped: a
    later entry may describe an older release.
    """
    text = _decode_readme_text(content)
    if text is None:
        return None
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if _CHANGELOG_HEADING.fullmatch(line.strip(_ASCII_SPACE)) is None:
            continue
        for entry in lines[index + 1 :]:
            stripped = entry.strip(_ASCII_SPACE)
            if stripped == "":
                continue
            match = _CHANGELOG_ENTRY.fullmatch(stripped)
            if match is None:
                return None
            version = match.group("version")
            return version if parse_release(version) is not None else None
        return None
    return None


_THEME_HEADER = re.compile(r"\A\s*/\*(?P<body>.*?)\*/", re.DOTALL)
_THEME_VERSION_FIELD = re.compile(r"Version[ \t]*:[ \t]*(.*)", re.IGNORECASE)


def parse_theme_style(content: bytes, theme_names: tuple[str, ...]) -> str | None:
    """Read the canonical Version header from a theme's initial style.css comment.

    A theme whose distributed readme is a license file carries its version in
    style.css instead. Only the first comment block is a header; a Version field
    anywhere else, a duplicate field, a child theme (``Template:``), a different
    Theme Name or a non-canonical version is rejected.
    """
    text = _decode_readme_text(content)
    if text is None:
        return None
    header = _THEME_HEADER.match(text)
    if header is None:
        return None
    theme_fields: list[str] = []
    version_fields: list[str] = []
    template_seen = False
    for line in header.group("body").splitlines():
        stripped = line.strip(_ASCII_SPACE)
        if stripped == "":
            continue
        name, separator, value = stripped.partition(":")
        if separator != ":":
            continue
        field = re.sub(r"[ \t]+", " ", name.strip(_ASCII_SPACE)).casefold()
        if field == "theme name":
            theme_fields.append(value.strip(_ASCII_SPACE))
        elif field == "version":
            match = _THEME_VERSION_FIELD.fullmatch(stripped)
            if match is None:
                return None
            version_fields.append(match.group(1).strip(_ASCII_SPACE))
        elif field == "template":
            template_seen = True
    if (
        template_seen is True
        or len(theme_fields) != 1
        or theme_fields[0] not in theme_names
        or len(version_fields) != 1
    ):
        return None
    release = parse_release(version_fields[0])
    if release is None:
        return None
    return version_fields[0]


def _canonical_path(path: str) -> str | None:
    """Limit base paths to literal, unambiguous directory segments."""
    if re.fullmatch(r"(?:/[A-Za-z0-9_.~-]+)*/?", path) is None:
        return None
    if any(part in (".", "..") for part in path.split("/")) is True:
        return None
    return path.rstrip("/")


def _same_origin_path(value: object, target: definitions.Target) -> str | None:
    if isinstance(value, str) is False:
        return None
    text = typing.cast(str, value)
    if any(ord(char) <= 32 for char in text) is True:
        return None
    try:
        url = parse.urlsplit(text)
        origin = parse.urlsplit(target.origin)
        port = (
            url.port if url.port is not None else (443 if url.scheme == "https" else 80)
        )
        if (
            url.scheme != origin.scheme
            or url.hostname != origin.hostname
            or port != target.port
            or url.username is not None
            or url.password is not None
            or url.query != ""
            or url.fragment != ""
        ):
            return None
    except ValueError:
        return None
    return _canonical_path(url.path)


def _index_base(
    record: dict[str, object], target: definitions.Target, home_base: str
) -> str | None:
    namespaces = record.get("namespaces")
    routes = record.get("routes")
    if isinstance(namespaces, list) is False or isinstance(routes, dict) is False:
        return None
    if "wp/v2" not in typing.cast(list[object], namespaces):
        return None
    route_map = typing.cast(dict[str, object], routes)
    if _same_origin_path(record.get("home"), target) != home_base:
        return None
    root = route_map.get("/")
    namespace = route_map.get("/wp/v2")
    if isinstance(root, dict) is False or isinstance(namespace, dict) is False:
        return None
    if typing.cast(dict[str, object], namespace).get("namespace") != "wp/v2":
        return None
    links = typing.cast(dict[str, object], root).get("_links")
    if isinstance(links, dict) is False:
        return None
    self_links = typing.cast(dict[str, object], links).get("self")
    if isinstance(self_links, list) is False:
        return None
    self_list = typing.cast(list[object], self_links)
    if len(self_list) != 1 or isinstance(self_list[0], dict) is False:
        return None
    href = typing.cast(dict[str, object], self_list[0]).get("href")
    if _same_origin_path(href, target) != home_base + "/wp-json":
        return None
    # WordPress's REST index url is siteurl, while home determines the REST root.
    return _same_origin_path(record.get("url"), target)


def read_installation_site_base(
    session: requests.Session,
    target: definitions.Target,
    home_base: str,
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
    deadline: float | None = None,
) -> str | None:
    """Return the WordPress core/siteurl base for one REST home base.

    Reads the same-origin REST index at ``home_base + '/wp-json/'`` and returns
    its verified same-origin ``url`` (siteurl) path, where ``wp-content`` lives;
    it can differ from the base serving the REST routes on a "WordPress in its
    own directory" site.
    """
    record = defensive_metadata.read_json(
        session,
        target,
        home_base + "/wp-json/",
        max_response_bytes=max_index_bytes,
        deadline=deadline,
    )
    if record is None:
        return None
    return _index_base(record, target, home_base)


def _installation_bases(
    session: requests.Session,
    target: definitions.Target,
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
    deadline: float | None = None,
) -> tuple[str, str] | None:
    """Return ``(home_base, site_base)`` for a verified WordPress REST index.

    ``home_base`` is the path that served ``/wp-json/`` (``get_home_url()``) and
    is where the REST routes live. ``site_base`` is the WordPress core
    directory (``siteurl``, where ``wp-content`` lives); the two differ on a
    "WordPress in its own directory" deployment. Candidate bases are the
    scanned path's deployment prefixes deepest first (keeping the shallowest
    prefixes when the chain exceeds the cap) followed by the origin root,
    capped at ``MAX_INDEX_BASES``.
    """
    if target.scheme not in ("http", "https"):
        return None
    raw_path = target.scanned_path or target.path
    canonical = _canonical_path(raw_path.split("?", 1)[0].split("#", 1)[0])
    prefixes: list[str] = []
    if canonical:
        parts = canonical.strip("/").split("/")
        chain = ["/" + "/".join(parts[:index]) for index in range(len(parts), 0, -1)]
        if len(chain) <= MAX_INDEX_BASES - 1:
            prefixes = chain
        else:
            prefixes = [chain[0]] + chain[-(MAX_INDEX_BASES - 2) :]
    bases = list(dict.fromkeys([*prefixes, ""]))
    for base in bases:
        if deadline is not None and time.monotonic() >= deadline:
            return None
        site_base = read_installation_site_base(
            session,
            target,
            base,
            max_index_bytes=max_index_bytes,
            deadline=deadline,
        )
        if site_base is not None:
            return base, site_base
    return None


def read_installation_base(
    session: requests.Session,
    target: definitions.Target,
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
) -> str | None:
    """Return only the WordPress core directory (site_base, i.e. siteurl).

    The returned base is the verified REST index's same-origin ``siteurl``,
    where ``wp-content`` lives. Callers that need the base serving ``/wp-json/``
    (``home_base``, the REST route root) must use
    ``read_advertised_release_details()`` instead; the two differ on a
    "WordPress in its own directory" site.
    """
    bases = _installation_bases(session, target, max_index_bytes=max_index_bytes)
    return None if bases is None else bases[1]


def _missing_static_path(
    session: requests.Session,
    target: definitions.Target,
    directory: str,
    *,
    deadline: float | None = None,
) -> bool:
    """Require a negative static-path control; redirects and failed reads are inconclusive."""
    timeout = float(defensive_metadata.TIMEOUT_SECONDS)
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        timeout = min(timeout, remaining)
    path = f"{directory}/asteroid-{uuid.uuid4().hex}.txt"
    try:
        with defensive_http.send_anonymous(
            session,
            "GET",
            target.origin + path,
            timeout=timeout,
        ) as response:
            return response.status_code in (404, 410) and len(response.history) == 0
    except requests.exceptions.RequestException:
        return False


def read_advertised_release(
    session: requests.Session,
    target: definitions.Target,
    readme_path: str,
    headings: tuple[str, ...],
    allow_section_headings: bool = False,
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
) -> tuple[str, str] | None:
    """Read only the selected static readme after independently corroborating WordPress."""
    details = read_advertised_release_details(
        session,
        target,
        readme_path,
        headings,
        allow_section_headings,
        max_index_bytes=max_index_bytes,
    )
    if details is None:
        return None
    release, path, _ = details
    return release, path


def _read_verified_readme(
    session: requests.Session,
    target: definitions.Target,
    readme_path: str,
    headings: tuple[str, ...],
    allow_section_headings: bool = False,
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
    deadline: float | None = None,
) -> tuple[bytes, str, str, str] | None:
    """Corroborate WordPress, read one readme and require its identity and control.

    Returns ``(content, readme_path, home_base, stable_tag)``. Callers decide
    whether the Stable tag is enough or whether the changelog must also be
    consulted; every gate that makes a readme trustworthy lives here once.
    """
    bases = _installation_bases(
        session, target, max_index_bytes=max_index_bytes, deadline=deadline
    )
    if bases is None:
        return None
    home_base, site_base = bases
    path = site_base + readme_path
    content = defensive_metadata.read_bytes(session, target, path, deadline=deadline)
    if content is None:
        return None
    stable_tag = parse_readme(content, headings, allow_section_headings)
    if (
        stable_tag is None
        or _missing_static_path(
            session, target, path.rsplit("/", 1)[0], deadline=deadline
        )
        is False
    ):
        return None
    return content, path, home_base, stable_tag


def read_advertised_release_details(
    session: requests.Session,
    target: definitions.Target,
    readme_path: str,
    headings: tuple[str, ...],
    allow_section_headings: bool = False,
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
    deadline: float | None = None,
) -> tuple[str, str, str] | None:
    """Read one readme and also return the home base that served the REST index.

    The third element is the base for REST routes (``get_home_url()``); the
    second is the readme path under the WordPress core directory, which can be a
    different, deeper directory on a "WordPress in its own directory" site.
    ``deadline`` is an optional ``time.monotonic()`` instant shared across the
    index, readme and missing-path reads.
    """
    verified = _read_verified_readme(
        session,
        target,
        readme_path,
        headings,
        allow_section_headings,
        max_index_bytes=max_index_bytes,
        deadline=deadline,
    )
    if verified is None:
        return None
    _, path, home_base, stable_tag = verified
    return stable_tag, path, home_base


def read_advertised_changelog_release(
    session: requests.Session,
    target: definitions.Target,
    readme_path: str,
    headings: tuple[str, ...],
    allow_section_headings: bool = False,
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
) -> tuple[str, str, str, str] | None:
    """Read a readme whose Stable tag is stale, using its latest changelog entry.

    Returns ``(advertised_release, readme_path, stable_tag, changelog_release)``
    where ``advertised_release`` is the higher canonical release of the two.
    A missing or non-canonical changelog entry is inconclusive, so a fixed
    release that kept the old Stable tag is never reported from the stale tag
    alone. Identity, WordPress corroboration and the missing-path control are
    the same as ``read_advertised_release_details``.
    """
    verified = _read_verified_readme(
        session,
        target,
        readme_path,
        headings,
        allow_section_headings,
        max_index_bytes=max_index_bytes,
    )
    if verified is None:
        return None
    content, path, _, stable_tag = verified
    changelog_release = parse_changelog_release(content)
    if changelog_release is None:
        return None
    stable_parts = parse_release(stable_tag)
    changelog_parts = parse_release(changelog_release)
    if stable_parts is None or changelog_parts is None:
        return None
    advertised = stable_tag if stable_parts >= changelog_parts else changelog_release
    return advertised, path, stable_tag, changelog_release


def read_advertised_theme_release(
    session: requests.Session,
    target: definitions.Target,
    style_path: str,
    theme_names: tuple[str, ...],
    *,
    max_index_bytes: int = MAX_INDEX_BYTES,
) -> tuple[str, str] | None:
    """Read only the selected theme style.css after corroborating WordPress."""
    base = read_installation_base(session, target, max_index_bytes=max_index_bytes)
    if base is None:
        return None
    path = base + style_path
    content = defensive_metadata.read_bytes(session, target, path)
    if content is None:
        return None
    release = parse_theme_style(content, theme_names)
    if (
        release is None
        or _missing_static_path(session, target, path.rsplit("/", 1)[0]) is False
    ):
        return None
    return release, path
