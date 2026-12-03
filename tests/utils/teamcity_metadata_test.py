"""Direct conformance tests for the shared TeamCity guest REST identity contract."""

from __future__ import annotations

import pytest
import requests
import requests_mock as req_mock

from agent import definitions as agent_definitions
from agent.utils import teamcity_metadata

TARGET = agent_definitions.Target(
    "https", "teamcity.example", 443, "/private?token=secret"
)
ORIGIN = "https://teamcity.example:443"
SERVER = ORIGIN + teamcity_metadata.SERVER_PATH
VERSION = SERVER + "/version"


def _metadata(version: str = "2026.1.1") -> dict[str, object]:
    numeric = version.split(" ")[0].split(".")
    return {
        "version": version,
        "versionMajor": int(numeric[0]),
        "versionMinor": int(numeric[1]),
        "buildNumber": "197346",
        "projects": {"href": "/app/rest/projects"},
        "vcsRoots": {"href": "/app/rest/vcs-roots"},
        "builds": {"href": "/app/rest/builds"},
    }


@pytest.mark.parametrize(
    ("scheme", "host", "accepted"),
    [
        ("http", "teamcity.example", True),
        ("https", "teamcity.example", True),
        ("https", "TEAMCITY.EXAMPLE.", True),
        ("ftp", "teamcity.example", False),
        ("https", "teamcity.com", False),
        ("https", "acme.teamcity.com", False),
        ("https", "teamcity.example.com", True),
    ],
)
def testAcceptTeamcity_onlyAcceptsHttpOriginsOutsideVendorCloud(
    scheme: str, host: str, accepted: bool
) -> None:
    target = agent_definitions.Target(scheme, host, 80)
    assert teamcity_metadata.accept_teamcity(target) is accepted


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("2026.1", (2026, 1, 0)),
        ("2026.01.0", (2026, 1, 0)),
        ("2026.1.1", (2026, 1, 1)),
        ("2026.12.9999", (2026, 12, 9999)),
        ("2026.2.2 (build 197346)", (2026, 2, 2)),
    ],
)
def testReadRelease_parsesConsistentNativeIdentity(
    version: str, expected: tuple[int, int, int]
) -> None:
    assert teamcity_metadata.read_release(_metadata(version)) == expected


@pytest.mark.parametrize(
    "version",
    [
        None,
        2026.1,
        "2026",
        "2026.1.01",
        "2026.1.1 EAP",
        "2026.1.1+patch",
        "2026.1.1 (build 999999)",
        "2026.1.1\n",
        " 2026.1.1",
    ],
)
def testReadRelease_rejectsAmbiguousVersion(version: object) -> None:
    assert teamcity_metadata.read_release(_metadata() | {"version": version}) is None


@pytest.mark.parametrize(
    "field",
    [
        "version",
        "versionMajor",
        "versionMinor",
        "buildNumber",
        "projects",
        "vcsRoots",
        "builds",
    ],
)
def testReadRelease_rejectsMissingIdentityField(field: str) -> None:
    record = _metadata()
    del record[field]
    assert teamcity_metadata.read_release(record) is None


@pytest.mark.parametrize(
    "extra",
    [
        {"versionMajor": 2025},
        {"versionMinor": 11},
        {"versionMinor": True},
        {"versionMajor": "2026"},
        {"versionMajor": 2026.0},
        {"buildNumber": 197346},
        {"buildNumber": "0197346"},
        {"buildNumber": ""},
        {"projects": {"href": "/projects"}},
        {"vcsRoots": {"href": "https://outside.example/app/rest/vcs-roots"}},
        {"builds": {"href": "/guestAuth/app/rest/builds"}},
        {"projects": "https://outside.example/app/rest/projects"},
    ],
)
def testReadRelease_rejectsConflictingIdentity(extra: dict[str, object]) -> None:
    assert teamcity_metadata.read_release(_metadata() | extra) is None


def testReadRelease_acceptsConsistentGuestAuthPrefix() -> None:
    record = _metadata()
    for field, resource in (
        ("projects", "projects"),
        ("vcsRoots", "vcs-roots"),
        ("builds", "builds"),
    ):
        record[field] = {"href": f"/guestAuth/app/rest/{resource}"}
    assert teamcity_metadata.read_release(record) == (2026, 1, 1)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"2026.1.1", True),
        (b"2026.1.1 (build 197346)", True),
        (b"  2026.2.2 (build 197346)\n", False),
        (b"2026.1.2", False),
        (b"2026.1.1 (build 999999)", False),
        (b"2026.1.1\n2026.1.1", False),
        (b"\xff\xfe", False),
        (None, False),
    ],
)
def testVersionMatches_rejectsConflictingOrMalformedCorroboration(
    content: bytes | None, expected: bool
) -> None:
    record = _metadata("2026.1.1")
    assert teamcity_metadata.version_matches(record, (2026, 1, 1), content) is expected


def testReadReleaseEvidence_whenAffected_readsCorroboration(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, json=_metadata("2026.1.6"))
    requests_mock.get(VERSION, text="2026.1.6")
    release = teamcity_metadata.read_release_evidence(
        requests.Session(), TARGET, {(2026, 1): 7}
    )
    assert release == (2026, 1, 6)
    assert [request.url for request in requests_mock.request_history] == [
        SERVER,
        VERSION,
    ]


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("2026.1.7", {(2026, 1): 7}),
        ("2026.2.3", {(2026, 1): 7, (2026, 2): 3}),
        ("2025.11.8", {(2026, 1): 7}),
    ],
)
def testReadReleaseEvidence_whenFixedOrUnassessed_skipsCorroboration(
    requests_mock: req_mock.Mocker,
    version: str,
    affected: dict[tuple[int, int], int],
) -> None:
    requests_mock.get(SERVER, json=_metadata(version))
    assert (
        teamcity_metadata.read_release_evidence(requests.Session(), TARGET, affected)
        is None
    )
    assert [request.url for request in requests_mock.request_history] == [SERVER]


def testReadReleaseEvidence_withoutMap_checksEveryParsedRelease(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, json=_metadata("2026.2.3"))
    requests_mock.get(VERSION, text="2026.2.3")
    assert teamcity_metadata.read_release_evidence(requests.Session(), TARGET) == (
        2026,
        2,
        3,
    )


def testReadReleaseEvidence_whenServerRejects_returnsNone(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, status_code=401)
    assert (
        teamcity_metadata.read_release_evidence(
            requests.Session(), TARGET, {(2026, 1): 7}
        )
        is None
    )


def testReadReleaseEvidence_whenDuplicateKey_returnsNone(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, content=b'{"version":"2026.1.1","version":"2026.1.2"}')
    assert (
        teamcity_metadata.read_release_evidence(
            requests.Session(), TARGET, {(2026, 1): 7}
        )
        is None
    )


def testReadReleaseEvidence_whenNotJson_returnsNone(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, content=b"not json")
    assert (
        teamcity_metadata.read_release_evidence(
            requests.Session(), TARGET, {(2026, 1): 7}
        )
        is None
    )


def testReadReleaseEvidence_whenOversized_returnsNone(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, content=b"x" * (256 * 1024 + 1))
    assert (
        teamcity_metadata.read_release_evidence(
            requests.Session(), TARGET, {(2026, 1): 7}
        )
        is None
    )


def testReadReleaseEvidence_whenCorroborationDisagrees_returnsNone(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, json=_metadata("2026.1.1"))
    requests_mock.get(VERSION, text="2026.1.2")
    assert (
        teamcity_metadata.read_release_evidence(
            requests.Session(), TARGET, {(2026, 1): 7}
        )
        is None
    )


def testReadReleaseEvidence_whenRedirected_returnsNone(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(
        SERVER,
        json=_metadata("2026.1.1"),
        status_code=302,
        headers={"Location": "https://outside.example/"},
    )
    requests_mock.get(
        "https://outside.example/",
        json=_metadata("2026.1.1"),
    )
    assert (
        teamcity_metadata.read_release_evidence(
            requests.Session(), TARGET, {(2026, 1): 7}
        )
        is None
    )
    assert [request.url for request in requests_mock.request_history] == [SERVER]


def testReadReleaseEvidence_neverForwardsTargetPathOrCredentials(
    requests_mock: req_mock.Mocker,
) -> None:
    requests_mock.get(SERVER, json=_metadata("2026.1.1"))
    requests_mock.get(VERSION, text="2026.1.1")
    session = requests.Session()
    session.headers["Authorization"] = "Bearer private"
    assert teamcity_metadata.read_release_evidence(session, TARGET, {(2026, 1): 7}) == (
        2026,
        1,
        1,
    )
    for request in requests_mock.request_history:
        assert "secret" not in request.url
        assert "Authorization" not in request.headers
