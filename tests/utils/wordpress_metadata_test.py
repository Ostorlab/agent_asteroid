"""Release parsing and readme identity contracts shared by WordPress checks."""

from __future__ import annotations

import time

import pytest
import requests
import requests_mock as req_mock

from agent import definitions
from agent.utils import wordpress_metadata


@pytest.mark.parametrize(
    "value,expected",
    [
        ("1", (1, 0, 0, 0)),
        ("1.3", (1, 3, 0, 0)),
        ("4.5.5.1", (4, 5, 5, 1)),
        ("0.9", (0, 9, 0, 0)),
        ("3.0.4.0", (3, 0, 4, 0)),
    ],
)
def testParseRelease_whenCanonical_normalizesWithoutTruncation(
    value: str, expected: tuple[int, ...]
) -> None:
    assert wordpress_metadata.parse_release(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        None,
        1,
        True,
        "",
        "1.2.3.4.5",
        "1.02",
        "1.2beta",
        "1.2+patched",
        " 1.2",
        "1.2 ",
        "10000",
        "١.٢",
    ],
)
def testParseRelease_whenAmbiguous_returnsNone(value: object) -> None:
    assert wordpress_metadata.parse_release(value) is None


@pytest.mark.parametrize("header", ["Version: 3.0.4\n", "Version: 3.0.4.0\n", ""])
def testParseReadme_whenConsistentExplicitVersion_keepsStableTag(header: str) -> None:
    body = f"=== Canto ===\nStable tag: 3.0.4\n{header}== Description ==\n<a href='https://example.com'>documentation</a>\n".encode()
    assert wordpress_metadata.parse_readme(body, ("Canto",)) == "3.0.4"


@pytest.mark.parametrize(
    "field",
    [
        "Text Domain: events-manager",
        "Domain Path: /languages",
        "Requires Plugins: woocommerce",
    ],
)
def testParseReadme_whenStandardHeaderFieldBeforeStableTag_accepts(
    field: str,
) -> None:
    body = f"=== Events Manager ===\n{field}\nStable tag: 7.4.10\n".encode()
    assert wordpress_metadata.parse_readme(body, ("Events Manager",)) == "7.4.10"


def testParseReadme_whenUnknownHeaderFieldBeforeStableTag_returnsNone() -> None:
    body = b"=== Events Manager ===\nUnknown Field: value\nStable tag: 7.4.10\n"
    assert wordpress_metadata.parse_readme(body, ("Events Manager",)) is None


def testParseReadme_whenNonUtf8_returnsNone() -> None:
    assert (
        wordpress_metadata.parse_readme(
            b"=== Canto ===\nStable tag: 3.0.4\n\xff", ("Canto",)
        )
        is None
    )


def testParseReadme_whenHeadingHasVendorWhitespace_acceptsExactName() -> None:
    body = b"=== Canto  ===\nStable tag: 3.0.4\n"
    assert wordpress_metadata.parse_readme(body, ("Canto",)) == "3.0.4"


def testParseReadme_whenPlainPluginNameFirstLine_acceptsExactName() -> None:
    body = (
        b"KiviCare - Clinic & Patient Management System (EHR)\n"
        b"Contributors: iqonicdesign\nStable tag: 4.5.6\n"
    )
    assert (
        wordpress_metadata.parse_readme(
            body, ("KiviCare - Clinic & Patient Management System (EHR)",)
        )
        == "4.5.6"
    )


@pytest.mark.parametrize(
    "first_line",
    [
        "KiviCare",
        "KiviCare - Clinic & Patient Management System (EHR) Fork",
        "Page not found",
        "Stable tag: 4.5.6",
    ],
)
def testParseReadme_whenPlainFirstLineIsNotTheExactName_returnsNone(
    first_line: str,
) -> None:
    body = f"{first_line}\nStable tag: 4.5.6\n".encode()
    assert (
        wordpress_metadata.parse_readme(
            body, ("KiviCare - Clinic & Patient Management System (EHR)",)
        )
        is None
    )


def testParseReadme_whenPlainNameAndLaterHeading_returnsNone() -> None:
    body = (
        b"KiviCare - Clinic & Patient Management System (EHR)\n"
        b"Stable tag: 4.5.6\n== Description ==\n=== Another plugin ===\n"
    )
    assert (
        wordpress_metadata.parse_readme(
            body, ("KiviCare - Clinic & Patient Management System (EHR)",)
        )
        is None
    )


def testParseReadme_whenChangelogMentionsHtmlTitle_keepsDocumentMetadata() -> None:
    body = (
        b"=== Canto ===\nStable tag: 3.0.4\n== Changelog ==\nFix the `<title>` tag.\n"
    )
    assert wordpress_metadata.parse_readme(body, ("Canto",)) == "3.0.4"


def testParseReadme_whenTagAppearsOnlyAfterSubsection_returnsNone() -> None:
    body = b"=== Canto ===\n= 3.0.4 =\nStable tag: 3.0.4\n"
    assert wordpress_metadata.parse_readme(body, ("Canto",)) is None


@pytest.mark.parametrize("heading", ["=== Change Log ===", "=== CHANGELOG ==="])
def testParseReadme_whenThreeEqualsChangelogHeading_accepts(heading: str) -> None:
    body = (
        f"=== Canto ===\nStable tag: 3.0.4\n\n{heading}\n\n= 3.0.5 (2026-07-30) =\n"
    ).encode()
    assert wordpress_metadata.parse_readme(body, ("Canto",)) == "3.0.4"


@pytest.mark.parametrize(
    "heading,expected",
    [("==== KEY FEATURES ====", "1.5.6.3"), ("=== Other plugin ===", None)],
)
def testParseReadme_whenLaterHeading_distinguishesSectionsFromPluginHeaders(
    heading: str, expected: str | None
) -> None:
    body = f"=== LA-Studio Element Kit for Elementor ===\nStable tag: 1.5.6.3\n== Description ==\n{heading}\n".encode()
    assert (
        wordpress_metadata.parse_readme(body, ("LA-Studio Element Kit for Elementor",))
        == expected
    )


def testParseReadme_whenSectionHeadingsAllowed_acceptsVerifiedShape() -> None:
    body = (
        b"=== WP Event Aggregator ===\nStable tag: 1.9.5\n"
        b"== Description ==\n=== Core Event Calendar Plugins ===\n"
    )
    assert wordpress_metadata.parse_readme(body, ("WP Event Aggregator",)) is None
    assert (
        wordpress_metadata.parse_readme(body, ("WP Event Aggregator",), True) == "1.9.5"
    )


def testParseReadme_whenSectionHeadingsAllowed_keepsOneHeaderStableTag() -> None:
    duplicate = (
        b"=== WP Event Aggregator ===\nStable tag: 1.9.5\nStable tag: 1.9.6\n"
        b"=== Section ===\n"
    )
    late = (
        b"=== WP Event Aggregator ===\n== Description ==\nStable tag: 1.9.5\n"
        b"=== Section ===\n"
    )
    assert (
        wordpress_metadata.parse_readme(duplicate, ("WP Event Aggregator",), True)
        is None
    )
    assert wordpress_metadata.parse_readme(late, ("WP Event Aggregator",), True) is None


def _index(origin: str, home: str, site: str) -> dict[str, object]:
    return {
        "name": "Example",
        "url": site,
        "home": home,
        "namespaces": ["wp/v2"],
        "routes": {
            "/": {"_links": {"self": [{"href": home + "/wp-json/"}]}},
            "/wp/v2": {"namespace": "wp/v2"},
        },
    }


def testReadInstallationSiteBase_whenIndexVerifies_returnsSiteBase(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    origin = "http://wp.example:8080"
    target = definitions.Target(
        "http", "wp.example", 8080, path="/", scanned_path="/blog"
    )
    requests_mock.get(
        origin + "/blog/wp-json/",
        json=_index(origin, origin + "/blog", origin + "/blog/wp"),
    )

    result = wordpress_metadata.read_installation_site_base(
        requests.Session(), target, "/blog"
    )

    assert result == "/blog/wp"


def testReadInstallationSiteBase_whenIndexMissing_returnsNone(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    origin = "http://wp.example:8080"
    target = definitions.Target(
        "http", "wp.example", 8080, path="/", scanned_path="/blog"
    )
    requests_mock.get(origin + "/blog/wp-json/", status_code=404, text="not found")

    assert (
        wordpress_metadata.read_installation_site_base(
            requests.Session(), target, "/blog"
        )
        is None
    )


@pytest.mark.parametrize("mismatch", ["home", "self"])
def testReadInstallationSiteBase_whenHomeOrSelfHrefMismatches_returnsNone(
    requests_mock: req_mock.mocker.Mocker, mismatch: str
) -> None:
    origin = "http://wp.example:8080"
    target = definitions.Target(
        "http", "wp.example", 8080, path="/", scanned_path="/blog"
    )
    index = _index(
        origin,
        origin + "/other" if mismatch == "home" else origin + "/blog",
        origin + "/blog/wp",
    )
    if mismatch == "self":
        routes = index["routes"]
        assert isinstance(routes, dict)
        root = routes["/"]
        assert isinstance(root, dict)
        links = root["_links"]
        assert isinstance(links, dict)
        links["self"] = [{"href": origin + "/other/wp-json/"}]
    requests_mock.get(origin + "/blog/wp-json/", json=index)

    assert (
        wordpress_metadata.read_installation_site_base(
            requests.Session(), target, "/blog"
        )
        is None
    )


def testReadInstallationSiteBase_whenDeadlineExpired_returnsNoneWithoutRequest(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    origin = "http://wp.example:8080"
    target = definitions.Target(
        "http", "wp.example", 8080, path="/", scanned_path="/blog"
    )
    requests_mock.get(
        origin + "/blog/wp-json/",
        json=_index(origin, origin + "/blog", origin + "/blog/wp"),
    )

    result = wordpress_metadata.read_installation_site_base(
        requests.Session(),
        target,
        "/blog",
        deadline=time.monotonic() - 1,
    )

    assert result is None
    assert requests_mock.call_count == 0


def testReadInstallationBase_whenScannedPathHasMultipleSegments_probesOrderedBases(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    origin = "http://wp.example:8080"
    requests_mock.get(req_mock.ANY, status_code=404, text="not found")
    target = definitions.Target(
        "http",
        "wp.example",
        8080,
        path="/",
        scanned_path="/blog/shop/product/",
    )

    result = wordpress_metadata.read_installation_base(requests.Session(), target)

    assert result is None
    assert [request.path for request in requests_mock.request_history] == [
        "/blog/shop/product/wp-json/",
        "/blog/shop/wp-json/",
        "/blog/wp-json/",
        "/wp-json/",
    ]
    assert all(
        request.url.startswith(origin) for request in requests_mock.request_history
    )


def testReadInstallationBase_whenScannedPathExceedsBaseCap_keepsFullShallowAndRoot(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    requests_mock.get(req_mock.ANY, status_code=404, text="not found")
    target = definitions.Target(
        "http",
        "wp.example",
        8080,
        path="/",
        scanned_path="/one/two/three/four/five/",
    )

    result = wordpress_metadata.read_installation_base(requests.Session(), target)

    assert result is None
    assert wordpress_metadata.MAX_INDEX_BASES == 4
    assert [request.path for request in requests_mock.request_history] == [
        "/one/two/three/four/five/wp-json/",
        "/one/two/wp-json/",
        "/one/wp-json/",
        "/wp-json/",
    ]


def testReadAdvertisedReleaseDetails_whenHomeAndSiteDiffer_returnsBothBases(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    origin = "http://wp.example:8080"
    target = definitions.Target(
        "http", "wp.example", 8080, path="/", scanned_path="/blog"
    )
    requests_mock.get(
        origin + "/blog/wp-json/",
        json=_index(origin, origin + "/blog", origin + "/blog/wp"),
    )
    requests_mock.get(
        origin + "/blog/wp/wp-content/plugins/canto/readme.txt",
        content=b"=== Canto ===\nStable tag: 3.0.4\n",
    )
    requests_mock.get(
        req_mock.ANY,
        additional_matcher=lambda request: "/asteroid-" in request.url,
        status_code=404,
        text="not found",
    )

    result = wordpress_metadata.read_advertised_release_details(
        requests.Session(), target, "/wp-content/plugins/canto/readme.txt", ("Canto",)
    )

    assert result == (
        "3.0.4",
        "/blog/wp/wp-content/plugins/canto/readme.txt",
        "/blog",
    )


def testReadAdvertisedReleaseDetails_whenDeadlineExpired_returnsNoneWithoutRequest(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    origin = "http://wp.example:8080"
    target = definitions.Target("http", "wp.example", 8080, path="/")
    requests_mock.get(
        origin + "/wp-json/",
        json=_index(origin, origin, origin),
    )

    result = wordpress_metadata.read_advertised_release_details(
        requests.Session(),
        target,
        "/wp-content/plugins/canto/readme.txt",
        ("Canto",),
        deadline=time.monotonic() - 1,
    )

    assert result is None
    assert requests_mock.call_count == 0


@pytest.mark.parametrize(
    "entry,expected",
    [
        ("= 1.56.2 (2026-07-30) =", "1.56.2"),
        ("= 1.56.2 =", "1.56.2"),
        ("= 1.56 (2026-07-30) =", "1.56"),
        ("= 1.56.2.1 (2026-07-30) =", "1.56.2.1"),
    ],
)
def testParseChangelogRelease_whenCanonical_returnsVersion(
    entry: str, expected: str
) -> None:
    body = f"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\n{entry}\n\n- Fix.".encode()
    assert wordpress_metadata.parse_changelog_release(body) == expected


@pytest.mark.parametrize(
    "body",
    [
        b"=== Forminator ===\nStable tag: 1.56.0\n",
        b"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\n= Unreleased =\n",
        b"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\n= v1.56.2 (date) =\n",
        b"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\n= 1.56.2 (unreleased) =\n",
        b"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\n= 1.56.2 (beta) =\n",
        b"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\nThe next release is 1.56.2\n",
        b"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\n",
    ],
)
def testParseChangelogRelease_whenMissingOrNonCanonical_returnsNone(
    body: bytes,
) -> None:
    assert wordpress_metadata.parse_changelog_release(body) is None


@pytest.mark.parametrize(
    "heading", ["== Changelog ==", "== CHANGELOG ==", "=== Change Log ==="]
)
def testParseChangelogRelease_whenHeadingVariant_returnsFirstEntry(
    heading: str,
) -> None:
    body = f"=== Forminator ===\nStable tag: 1.56.0\n\n{heading}\n\n= 1.56.2 (2026-07-30) =\n".encode()
    assert wordpress_metadata.parse_changelog_release(body) == "1.56.2"


def testParseChangelogRelease_whenFirstEntryIsNotCanonical_doesNotSkip() -> None:
    body = (
        b"=== Forminator ===\nStable tag: 1.56.0\n\n== Changelog ==\n\n"
        b"= Unreleased =\n\n= 1.56.1 (2026-07-28) =\n"
    )
    assert wordpress_metadata.parse_changelog_release(body) is None
