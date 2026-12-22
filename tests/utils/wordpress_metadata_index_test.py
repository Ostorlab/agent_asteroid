"""The WordPress REST-index default must survive a WooCommerce-sized index."""

from __future__ import annotations

import requests
import requests_mock as req_mock

from agent import definitions
from agent.utils import wordpress_metadata

ORIGIN = "http://wp.example:8080"
TARGET = definitions.Target("http", "wp.example", 8080)
README_PATH = "/wp-content/plugins/canto/readme.txt"


def _index(padding: int) -> dict[str, object]:
    return {
        "name": "Example",
        "url": ORIGIN,
        "home": ORIGIN,
        "namespaces": ["wp/v2"],
        "routes": {
            "/": {"_links": {"self": [{"href": ORIGIN + "/wp-json/"}]}},
            "/wp/v2": {"namespace": "wp/v2"},
        },
        "padding": "x" * padding,
    }


def _setup(requests_mock: req_mock.mocker.Mocker, padding: int) -> None:
    requests_mock.get(ORIGIN + "/wp-json/", json=_index(padding))
    requests_mock.get(
        ORIGIN + README_PATH, content=b"=== Canto ===\nStable tag: 3.0.4\n"
    )
    requests_mock.get(
        req_mock.ANY,
        additional_matcher=lambda request: "/asteroid-" in request.url,
        status_code=404,
        text="not found",
    )


def testReadAdvertisedRelease_whenIndexExceedsLegacyCap_attributes(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    # Over the old 256 KiB shared cap but under the 2 MiB index bound.
    _setup(requests_mock, 300 * 1024)

    result = wordpress_metadata.read_advertised_release(
        requests.Session(), TARGET, README_PATH, ("Canto",)
    )

    assert result == ("3.0.4", README_PATH)


def testReadAdvertisedRelease_whenIndexExceedsIndexBound_returnsNone(
    requests_mock: req_mock.mocker.Mocker,
) -> None:
    _setup(requests_mock, 2 * 1024 * 1024 + 1024)

    result = wordpress_metadata.read_advertised_release(
        requests.Session(), TARGET, README_PATH, ("Canto",)
    )

    assert result is None
