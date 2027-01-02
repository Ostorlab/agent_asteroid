"""Unit tests for Agent Asteroid: CVE-2025-22457"""

import json
import pathlib
from unittest import mock

import pytest
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions as utils_definitions
from pytest_mock import plugin

import agent.asteroid_agent as asteroid_module
import agent.definitions as target_definitions
import agent.exploits_registry as registry
from agent import exploits
from agent.exploits import cve_2025_22457


@pytest.mark.parametrize(
    "cve,detector_name",
    [
        ("CVE-2021-44228", "CVE202144228Exploit"),
        ("CVE-2022-22965", "CVE202222965Exploit"),
        ("CVE-2022-42889", "CVE202242889Exploit"),
        ("CVE-2026-102610", "CVE2026102610Exploit"),
        ("CVE-2026-114516", "CVE2026114516Exploit"),
        ("CVE-2026-114938", "CVE2026114938Exploit"),
        ("CVE-2026-126755", "CVE2026126755Exploit"),
        ("CVE-2026-126997", "CVE2026126997Exploit"),
        ("CVE-2026-127286", "CVE2026127286Exploit"),
        ("CVE-2026-129485", "CVE2026129485Exploit"),
        ("CVE-2026-129493", "CVE2026129493Exploit"),
        ("CVE-2026-129877", "CVE2026129877Exploit"),
        ("CVE-2026-130081", "CVE2026130081Exploit"),
        ("CVE-2026-130860", "CVE2026130860Exploit"),
        ("CVE-2026-130867", "CVE2026130867Exploit"),
        ("CVE-2026-63189", "CVE202663189Exploit"),
        ("CVE-2026-134167", "CVE2026134167Exploit"),
        ("CVE-2026-134249", "CVE2026134249Exploit"),
        ("CVE-2026-160235", "CVE2026160235Exploit"),
        ("CVE-2026-134748", "CVE2026134748Exploit"),
        ("CVE-2026-145178", "CVE2026145178Exploit"),
        ("CVE-2026-150738", "CVE2026150738Exploit"),
        ("CVE-2026-131971", "CVE2026131971Exploit"),
        ("CVE-2026-134825", "CVE2026134825Exploit"),
        ("CVE-2026-55508", "CVE202655508Exploit"),
        ("CVE-2026-77338", "CVE202677338Exploit"),
        ("CVE-2026-69158", "CVE202669158Exploit"),
        ("CVE-2026-77367", "CVE202677367Exploit"),
        ("CVE-2026-82489", "CVE202682489Exploit"),
        ("CVE-2026-53998", "CVE202653998Exploit"),
        ("CVE-2026-59822", "CVE202659822Exploit"),
        ("CVE-2026-49869", "CVE202649869Exploit"),
        ("CVE-2026-96652", "CVE202696652Exploit"),
        ("CVE-2026-96654", "CVE202696652Exploit"),
        ("CVE-2026-96655", "CVE202696652Exploit"),
        ("CVE-2026-96656", "CVE202696652Exploit"),
        ("CVE-2023-49105", "CVE202349105Exploit"),
        ("CVE-2026-123910", "CVE2026123910Exploit"),
        ("CVE-2026-123911", "CVE2026123910Exploit"),
        ("CVE-2026-123903", "CVE2026123903Exploit"),
        ("CVE-2026-129514", "CVE2026129514Exploit"),
        ("CVE-2026-137826", "CVE2026137826Exploit"),
        ("CVE-2026-120705", "CVE2026120705Exploit"),
        ("CVE-2026-120701", "CVE2026120701Exploit"),
        ("CVE-2026-129243", "CVE2026129243Exploit"),
        ("CVE-2026-129244", "CVE2026129244Exploit"),
        ("CVE-2026-137955", "CVE2026137955Exploit"),
        ("CVE-2026-120706", "CVE2026120706Exploit"),
        ("CVE-2026-138078", "CVE2026138078Exploit"),
        ("CVE-2026-138331", "CVE2026138331Exploit"),
        ("CVE-2026-136113", "CVE2026136113Exploit"),
        ("CVE-2026-138113", "CVE2026138113Exploit"),
        ("CVE-2026-140123", "CVE2026140123Exploit"),
        ("CVE-2026-141380", "CVE2026141380Exploit"),
        ("CVE-2026-142241", "CVE2026142241Exploit"),
        ("CVE-2026-137330", "CVE2026137330Exploit"),
        ("CVE-2026-25137", "CVE202625137Exploit"),
        ("CVE-2026-60137", "CVE202660137Exploit"),
        ("CVE-2026-68548", "CVE202668548Exploit"),
        ("CVE-2026-145179", "CVE2026145179Exploit"),
        ("CVE-2026-133538", "CVE2026133538Exploit"),
        ("CVE-2026-142748", "NemesIISExploit"),
        ("CVE-2026-145705", "IIS2BleedExploit"),
        ("CVE-2026-105519", "IISPathEquivalenceExploit"),
        ("CVE-2026-130807", "CVE2026130807Exploit"),
        ("CVE-2026-149209", "CVE2026149209Exploit"),
        ("CVE-2026-141126", "CVE2026141126Exploit"),
        ("CVE-2026-118158", "CVE2026118158Exploit"),
        ("CVE-2026-132575", "CVE2026118158Exploit"),
        ("CVE-2026-130196", "CVE2026130196Exploit"),
        ("CVE-2026-136562", "CVE2026130196Exploit"),
        ("CVE-2026-149771", "CVE2026149771Exploit"),
        ("CVE-2026-147671", "CVE2026147671Exploit"),
        ("CVE-2026-149710", "CVE2026149710Exploit"),
        ("CVE-2026-160819", "CVE2026160819Exploit"),
        ("CVE-2026-145783", "CVE2026145783Exploit"),
        ("CVE-2026-129747", "CVE2026129747Exploit"),
        ("CVE-2026-56164", "CVE202656164Exploit"),
        ("CVE-2026-150705", "CVE2026150705Exploit"),
        ("CVE-2026-150734", "CVE2026150734Exploit"),
        ("CVE-2026-150687", "CVE2026150687Exploit"),
        ("CVE-2026-77279", "CVE202677279Exploit"),
        ("CVE-2026-95858", "CVE202695858Exploit"),
        ("CVE-2026-149986", "CVE2026149986Exploit"),
        ("CVE-2026-149799", "CVE2026149799Exploit"),
        ("CVE-2026-92696", "CVE202692696Exploit"),
        ("CVE-2026-102288", "CVE2026102288Exploit"),
        ("CVE-2026-150741", "CVE2026150741Exploit"),
        ("CVE-2026-150771", "CVE2026150771Exploit"),
        ("CVE-2026-151643", "CVE2026151643Exploit"),
        ("CVE-2026-150767", "CVE2026150767Exploit"),
        ("CVE-2026-115487", "CVE2026115487Exploit"),
        ("CVE-2026-152634", "CVE2026152634Exploit"),
        ("CVE-2026-151973", "CVE2026151973Exploit"),
        ("CVE-2026-92264", "CVE202692264Exploit"),
        ("CVE-2026-127507", "CVE2026127507Exploit"),
        ("CVE-2026-77244", "CVE202677244Exploit"),
        ("CVE-2026-154382", "CVE2026154382Exploit"),
        ("CVE-2026-138352", "CVE2026138352Exploit"),
        ("CVE-2026-32855", "CVE202632855Exploit"),
        ("CVE-2026-155908", "CVE2026155908Exploit"),
        ("CVE-2026-155664", "CVE2026155664Exploit"),
        ("CVE-2026-155660", "CVE2026155660Exploit"),
        ("CVE-2026-155920", "CVE2026155920Exploit"),
        ("CVE-2026-155382", "CVE2026155382Exploit"),
        ("CVE-2026-156569", "CVE2026156569Exploit"),
        ("CVE-2026-156925", "CVE2026156925Exploit"),
        ("CVE-2026-157251", "CVE2026157251Exploit"),
        ("CVE-2026-157252", "CVE2026157251Exploit"),
        ("CVE-2026-157253", "CVE2026157251Exploit"),
        ("CVE-2026-157915", "CVE2026157915Exploit"),
        ("CVE-2026-147178", "CVE2026147178Exploit"),
        ("CVE-2026-78035", "CVE202678035Exploit"),
        ("CVE-2026-102738", "CVE2026102738Exploit"),
        ("CVE-2026-144980", "CVE2026144980Exploit"),
        ("CVE-2026-158247", "CVE2026158247Exploit"),
        ("CVE-2026-159152", "CVE2026159152Exploit"),
        ("CVE-2026-158987", "CVE2026158987Exploit"),
        ("CVE-2026-159153", "CVE2026159153Exploit"),
        ("CVE-2026-159621", "CVE2026159621Exploit"),
        ("CVE-2026-159433", "CVE2026159433Exploit"),
        ("CVE-2026-159131", "CVE2026159131Exploit"),
        ("CVE-2026-115737", "CVE2026115737Exploit"),
        ("CVE-2026-156320", "CVE2026156320Exploit"),
        ("CVE-2026-159334", "CVE2026159334Exploit"),
        ("CVE-2026-160403", "CVE2026160403Exploit"),
        ("CVE-2026-159658", "CVE2026159658Exploit"),
        ("CVE-2026-160445", "CVE2026160445Exploit"),
        ("CVE-2026-160558", "CVE2026160558Exploit"),
        ("CVE-2026-160559", "CVE2026160559Exploit"),
        ("CVE-2026-139968", "CVE2026139968Exploit"),
        ("CVE-2026-154040", "CVE2026139968Exploit"),
        ("CVE-2026-150519", "CVE2026139968Exploit"),
        ("CVE-2026-132068", "CVE2026132068Exploit"),
        ("CVE-2026-160567", "CVE2026160567Exploit"),
        ("CVE-2026-160550", "CVE2026160550Exploit"),
        ("CVE-2026-160697", "CVE2026160697Exploit"),
        ("CVE-2026-160657", "CVE2026160657Exploit"),
        ("CVE-2026-55815", "CVE202655815Exploit"),
        ("CVE-2026-160854", "CVE2026160854Exploit"),
        ("CVE-2026-160795", "CVE2026160795Exploit"),
        ("CVE-2026-161211", "CVE2026161211Exploit"),
        ("CVE-2026-161356", "CVE2026161356Exploit"),
        ("CVE-2026-161347", "CVE2026161347Exploit"),
        ("CVE-2020-15175", "CVE202015175Exploit"),
        ("CVE-2026-162150", "CVE2026162150Exploit"),
        ("CVE-2026-162586", "CVE2026162586Exploit"),
        ("CVE-2026-162563", "CVE2026162563Exploit"),
        ("CVE-2026-162407", "CVE2026162407Exploit"),
        ("CVE-2026-65691", "CVE202665691Exploit"),
        ("CVE-2026-162879", "CVE2026162879Exploit"),
        ("CVE-2026-162000", "CVE2026162000Exploit"),
        ("CVE-2026-163463", "CVE2026163463Exploit"),
        ("CVE-2026-163630", "CVE2026163630Exploit"),
        ("CVE-2026-162432", "CVE2026162432Exploit"),
        ("CVE-2026-163740", "CVE2026163740Exploit"),
        ("CVE-2026-106610", "CVE2026106610Exploit"),
        ("CVE-2026-100743", "CVE2026106610Exploit"),
        ("CVE-2026-163906", "CVE2026163906Exploit"),
        ("CVE-2026-163495", "CVE2026163495Exploit"),
        ("CVE-2026-163973", "CVE2026163973Exploit"),
        ("CVE-2026-163974", "CVE2026163974Exploit"),
        ("CVE-2026-163961", "CVE2026163961Exploit"),
        ("CVE-2026-163955", "CVE2026163955Exploit"),
        ("CVE-2026-163975", "CVE2026163975Exploit"),
        ("CVE-2026-163931", "CloudCmdEditorStaticTraversalExploit"),
        ("CVE-2026-163932", "CloudCmdEditorStaticTraversalExploit"),
        ("CVE-2026-163933", "CloudCmdEditorStaticTraversalExploit"),
        ("CVE-2026-163934", "CloudCmdEditorStaticTraversalExploit"),
        ("CVE-2026-81735", "CVE202681735Exploit"),
        ("CVE-2026-15977", "SGLangControlPlaneExploit"),
        ("CVE-2026-15978", "SGLangControlPlaneExploit"),
        ("CVE-2026-156503", "CVE2026156503Exploit"),
    ],
)
def testAgent_whenWebMetadataCveSelected_loadsItsRegisteredDetector(
    cve: str, detector_name: str
) -> None:
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps([cve]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    scanner = asteroid_module.AsteroidAgent(definition, settings)
    assert len(scanner.exploits) == 1
    assert type(scanner.exploits[0]).__name__ == detector_name
    assert cve in scanner.exploits[0].metadata.cve_ids


def testAccept_whenHttpsAndVulnerableVersion_shouldReturnTrue() -> None:
    """Test accept method with valid conditions."""
    exploit = cve_2025_22457.CVE202522457Exploit()
    target = target_definitions.Target("https", "localhost", 443)

    # Mock requests.get to return a vulnerable version response
    mock_response = mock.Mock()
    mock_response.text = '<PARAM NAME="ProductVersion" VALUE="22.7R2.4"><PARAM NAME="ProductName" VALUE="Ivanti Connect Secure">'
    mock_response.status_code = 200

    # Only mock requests.get and let the real _grab_version_info run
    with mock.patch("requests.get", return_value=mock_response):
        assert exploit.accept(target) is True


def testAccept_whenHttp_shouldReturnFalse() -> None:
    """Test accept method with HTTP target."""
    exploit = cve_2025_22457.CVE202522457Exploit()
    target = target_definitions.Target("http", "localhost", 80)

    # Should return False for HTTP without even making a request
    assert exploit.accept(target) is False


def testCheck_whenTargetIsVulnerable_shouldReportVulnerability() -> None:
    """Test check method with vulnerable target."""
    exploit = cve_2025_22457.CVE202522457Exploit()
    target = target_definitions.Target("https", "localhost", 443)

    # Mock the accept method to return True
    with (
        mock.patch.object(exploit, "accept", return_value=True),
        mock.patch("agent.exploits.cve_2025_22457._check_crash", return_value=True),
    ):
        vulnerabilities = exploit.check(target)

        assert len(vulnerabilities) == 1
        assert vulnerabilities[0].entry.title == cve_2025_22457.VULNERABILITY_TITLE
        assert vulnerabilities[0].entry.risk_rating == cve_2025_22457.RISK_RATING
        assert vulnerabilities[0].vulnerability_location is not None
        assert vulnerabilities[0].dna is not None


def testCheck_whenVersionCheckFails_shouldNotReportVulnerability() -> None:
    """Test check method when version check fails."""
    exploit = cve_2025_22457.CVE202522457Exploit()
    target = target_definitions.Target("https", "localhost", 443)

    # Mock the accept method to return False (version check failure)
    with mock.patch.object(exploit, "accept", return_value=False):
        vulnerabilities = exploit.check(target)
        assert len(vulnerabilities) == 0


def testCheck_whenNoCrash_shouldNotReportVulnerability() -> None:
    """Test check method when target doesn't crash."""
    exploit = cve_2025_22457.CVE202522457Exploit()
    target = target_definitions.Target("https", "localhost", 443)

    # Mock the accept method to return True but _check_crash to return False
    with (
        mock.patch.object(exploit, "accept", return_value=True),
        mock.patch("agent.exploits.cve_2025_22457._check_crash", return_value=False),
    ):
        vulnerabilities = exploit.check(target)

        assert len(vulnerabilities) == 0


def testCheck_whenVersionNotVulnerable_shouldNotReportVulnerability() -> None:
    """Test check method when version is not vulnerable."""
    exploit = cve_2025_22457.CVE202522457Exploit()
    target = target_definitions.Target("https", "localhost", 443)

    # Mock requests.get to return a patched version response
    with mock.patch.object(exploit, "accept", return_value=False):
        vulnerabilities = exploit.check(target)
        assert len(vulnerabilities) == 0


def testAgent_whenWordPressCveSelected_loadsExactlyOneProfile() -> None:
    """Each profile survives registration and the real custom_cve_list filter."""
    cves = (
        "CVE-2024-5333",
        "CVE-2023-3452",
        "CVE-2025-12536",
        "CVE-2026-2416",
        "CVE-2025-69411",
        "CVE-2025-13801",
        "CVE-2025-9209",
        "CVE-2025-12841",
        "CVE-2026-8181",
        "CVE-2025-13773",
        "CVE-2026-9290",
        "CVE-2026-1980",
        "CVE-2026-39468",
        "CVE-2019-14793",
        "CVE-2026-4060",
        "CVE-2026-49772",
        "CVE-2026-52715",
        "CVE-2026-9848",
        "CVE-2026-3296",
        "CVE-2026-130081",
        "CVE-2026-76504",
        "CVE-2026-77295",
        "CVE-2026-73969",
        "CVE-2026-63189",
        "CVE-2026-134167",
        "CVE-2026-77338",
        "CVE-2026-69158",
        "CVE-2026-130867",
        "CVE-2026-135641",
        "CVE-2026-135024",
        "CVE-2026-109586",
        "CVE-2026-126756",
        "CVE-2026-142461",
        "CVE-2026-145201",
        "CVE-2026-135648",
        "CVE-2026-92264",
        "CVE-2026-154382",
        "CVE-2026-138352",
        "CVE-2026-150885",
        "CVE-2026-150907",
        "CVE-2026-150940",
        "CVE-2026-150953",
        "CVE-2026-125632",
        "CVE-2026-156125",
        "CVE-2026-86036",
        "CVE-2026-15748",
    )
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    keys: set[str] = set()
    for cve in cves:
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/asteroid",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="custom_cve_list",
                    type="array",
                    value=json.dumps([cve]).encode(),
                )
            ],
            healthcheck_port=0,
            redis_url="redis://guest:guest@localhost:6379",
        )
        scanner = asteroid_module.AsteroidAgent(definition, settings)
        assert len(scanner.exploits) == 1
        assert scanner.exploits[0].metadata.cve_ids == [cve]
        keys.add(scanner.exploits[0].__key__)
    assert len(keys) == len(cves)


def testAgent_whenCustomCVEPassed_shouldScanOnlyTheScope(
    agent_mock: list[message.Message],
) -> None:
    """Fixture of the Nmap Agent to be used for testing purposes."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/asteroid",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="custom_cve_list",
                    type="array",
                    value=json.dumps(
                        [
                            "CVE-2014-0780",
                            "CVE-2025-27364",
                        ]
                    ).encode(),
                )
            ],
            healthcheck_port=5301,
            redis_url="redis://guest:guest@localhost:6379",
        )

        agent = asteroid_module.AsteroidAgent(definition, settings)

        assert len(agent.exploits) == 2
        found_cves: list[str] = []
        for exploit in agent.exploits:
            found_cves.extend(exploit.metadata.cve_ids)

        assert "CVE-2014-0780" in found_cves
        assert "CVE-2025-27364" in found_cves


def testAgent_whenCustomCVEsMatchCVEIDsInMetadatabutNotPluginName_shouldScanOnlyTheScope(
    agent_mock: list[message.Message],
) -> None:
    """Even if the plugin's name doesn’t match the CVEs passed, the agent should still include it in the scan if its metadata contains matching CVEs."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/asteroid",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[
                utils_definitions.Arg(
                    name="custom_cve_list",
                    type="array",
                    value=json.dumps(
                        [
                            "CVE-2014-0780",
                            "CVE-2025-27364",
                            "CVE-2025-48828",
                            "CVE-2018-10562",
                        ]
                    ).encode(),
                )
            ],
            healthcheck_port=5301,
            redis_url="redis://guest:guest@localhost:6379",
        )

        agent = asteroid_module.AsteroidAgent(definition, settings)

        assert len(agent.exploits) == 4
        found_cves: list[str] = []
        for exploit in agent.exploits:
            found_cves.extend(exploit.metadata.cve_ids)

        assert "CVE-2014-0780" in found_cves
        assert "CVE-2025-27364" in found_cves
        assert "CVE-2025-48828" in found_cves
        assert "CVE-2018-10562" in found_cves


def testAgent_whenNoCustomCVEPassed_shouldSetAllExploits() -> None:
    """Ensure that when no custom CVE list is provided, the agent loads all available exploits."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/asteroid",
            bus_url="NA",
            bus_exchange_topic="NA",
            args=[],
            healthcheck_port=5301,
            redis_url="redis://guest:guest@localhost:6379",
        )
        agent = asteroid_module.AsteroidAgent(definition, settings)

        assert len(agent.exploits) >= 177
        assert len(agent.exploits) == len(registry.ExploitsRegistry.values())
        assert {exploit.__key__ for exploit in agent.exploits} == {
            registered.__key__ for registered in registry.ExploitsRegistry.values()
        }


def testAgent_whenMetabaseCVEsRequested_loadsSevenIndependentDetectors() -> None:
    """Each Metabase CVE must be selectable independently through the agent."""
    cve_ids = {
        "CVE-2026-27464",
        "CVE-2026-33725",
        "CVE-2026-59826",
        "CVE-2026-59827",
        "CVE-2026-72898",
        "CVE-2026-72899",
        "CVE-2026-72900",
    }
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(sorted(cve_ids)).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 7
    assert {detector.metadata.reference for detector in agent.exploits} == cve_ids
    assert all(len(detector.metadata.cve_ids) == 1 for detector in agent.exploits)


def testAgent_whenGiteaCVEsRequested_loadsOnlyRegisteredRemoteDetectors() -> None:
    """The configuration-sensitive Docker advisory remains inventory-only."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    requested = ["CVE-2026-59774", "CVE-2026-60004", "CVE-2026-27771", "CVE-2021-45328"]
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(requested + ["CVE-2026-20896"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)
    assert len(agent.exploits) == 4
    assert {
        cve for detector in agent.exploits for cve in detector.metadata.cve_ids
    } == set(requested)


def testAgent_whenDefensiveCVEsRequested_loadsAllRequestedDetectors() -> None:
    """Ensure newly added 2025-2026 CVE detectors load via custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(
                    [
                        "CVE-2025-53770",
                        "CVE-2025-3248",
                        "CVE-2025-55182",
                        "CVE-2025-31324",
                    ]
                ).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )

    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 4
    assert {
        cve for detector in agent.exploits for cve in detector.metadata.cve_ids
    } == {
        "CVE-2025-53770",
        "CVE-2025-3248",
        "CVE-2025-55182",
        "CVE-2025-31324",
    }


def testAgent_whenN8nCVERequested_loadsOnlyRequestedDetector() -> None:
    """The n8n detector survives the actual custom_cve_list selection path."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-21858"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-21858"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-21858"]


def testAgent_whenICTBroadcastCVERequested_loadsOnlyRequestedDetector() -> None:
    """The ICTBroadcast response.php detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-73689"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-73689"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-73689"]


def testAgent_whenDockerMcpGatewayCVERequested_loadsOnlyRequestedDetector() -> None:
    """The Docker MCP Gateway detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-76092"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-76092"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-76092"]


def testAgent_whenEleSyncCVERequested_loadsOnlyRequestedDetector() -> None:
    """The EleSync static-asset traversal detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-86001"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-86001"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-86001"]


def testAgent_whenOneApiCVERequested_loadsOnlyRequestedDetector() -> None:
    """The One API default-root-credentials detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2023-54427"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2023-54427"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2023-54427"]


def testAgent_whenIisPathEquivalenceCVERequested_loadsOnlyRequestedDetector() -> None:
    """The CVE-2026-105519 detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-105519"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-105519"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-105519"]


def testAgent_whenShinyDatapathCVERequested_loadsOnlyRequestedDetector() -> None:
    """The CVE-2026-123728 detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-123728"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-123728"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-123728"]


def testAgent_whenKotoriExportCVERequested_loadsOnlyRequestedDetector() -> None:
    """The CVE-2026-160222 detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-160222"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-160222"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-160222"]


def testProcess_whenTargetIsUnreachable_runsNoExploit(
    asteroid_agent_instance: asteroid_module.AsteroidAgent,
    scan_message_domain_name: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=False)
    exploit = mock.MagicMock()
    asteroid_agent_instance.exploits = [exploit]

    asteroid_agent_instance.process(scan_message_domain_name)

    exploit.accept.assert_not_called()


def testProcess_whenTargetIsReachable_runsTheExploits(
    asteroid_agent_instance: asteroid_module.AsteroidAgent,
    scan_message_domain_name: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    exploit = mock.MagicMock()
    exploit.accept.return_value = False
    asteroid_agent_instance.exploits = [exploit]

    asteroid_agent_instance.process(scan_message_domain_name)

    exploit.accept.assert_called_once()


def testProcess_whenOneExploitRaises_reportsTheOtherExploitsFindings(
    asteroid_agent_instance: asteroid_module.AsteroidAgent,
    exploit_instance_with_report: type[target_definitions.Exploit],
    scan_message_domain_name: message.Message,
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    crashing_exploit = mock.MagicMock()
    crashing_exploit.accept.side_effect = RuntimeError("Event loop is closed")
    asteroid_agent_instance.exploits = [
        crashing_exploit,
        exploit_instance_with_report(),
    ]

    asteroid_agent_instance.process(scan_message_domain_name)

    assert len(agent_mock) == 1
    assert agent_mock[0].selector == "v3.report.vulnerability"
    assert agent_mock[0].data["title"] == "test"
    assert (
        asteroid_agent_instance.set_is_member(
            key=asteroid_module.ASTEROID_AGENT_KEY,
            value=scan_message_domain_name.data["name"],
        )
        is True
    )


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("Event loop is closed"),
        ValueError("filedescriptor out of range in select()"),
        OSError(24, "Too many open files"),
    ],
)
def testProcess_whenExploitCheckRaisesOperationalError_doesNotRaise(
    asteroid_agent_instance: asteroid_module.AsteroidAgent,
    scan_message_domain_name: message.Message,
    agent_mock: list[message.Message],
    mocker: plugin.MockerFixture,
    error: Exception,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    exploit = mock.MagicMock()
    exploit.accept.return_value = True
    exploit.check.side_effect = error
    asteroid_agent_instance.exploits = [exploit]

    asteroid_agent_instance.process(scan_message_domain_name)

    exploit.check.assert_called_once()
    assert len(agent_mock) == 0
    assert (
        asteroid_agent_instance.set_is_member(
            key=asteroid_module.ASTEROID_AGENT_KEY,
            value=scan_message_domain_name.data["name"],
        )
        is True
    )


def testProcess_whenExploitRaisesProgrammingError_propagatesIt(
    asteroid_agent_instance: asteroid_module.AsteroidAgent,
    scan_message_domain_name: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    exploit = mock.MagicMock()
    exploit.accept.side_effect = KeyError("missing")
    asteroid_agent_instance.exploits = [exploit]

    with pytest.raises(KeyError):
        asteroid_agent_instance.process(scan_message_domain_name)


def testProcess_whenSkippingUnreachableTargetsIsDisabled_runsTheExploits(
    asteroid_agent_instance: asteroid_module.AsteroidAgent,
    scan_message_domain_name: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    probe_mock = mocker.patch(
        "agent.reachability.is_target_reachable", return_value=False
    )
    exploit = mock.MagicMock()
    exploit.accept.return_value = False
    asteroid_agent_instance.exploits = [exploit]
    asteroid_agent_instance._skip_unreachable_targets = False

    asteroid_agent_instance.process(scan_message_domain_name)

    probe_mock.assert_not_called()
    exploit.accept.assert_called_once()


def testAgent_whenLoadingDetectors_excludesFileWritingMesopProbe() -> None:
    """The exec-py route persists submitted code before executing it."""
    exploits.import_all()
    assert all(
        "CVE-2026-33057" not in detector.metadata.cve_ids
        for detector in registry.ExploitsRegistry.values()
    )


def testAgent_whenRabbitMqOauthProxyCveRequested_loadsTheDetector() -> None:
    """The RabbitMQ OAuth2 token-proxy detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-144233"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-144233"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-144233"]


def testAgent_whenOfbizCatalogTraversalCveRequested_loadsTheDetector() -> None:
    """The OFBiz catalog WEB-INF traversal detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-134928"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-134928"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-134928"]


def testAgent_whenSabreDavTraversalCveRequested_loadsTheDetector() -> None:
    """The sabre/dav encoded traversal detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-142209"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-142209"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-142209"]


def testAgent_whenBudibasePublicSettingsCveRequested_loadsTheDetector() -> None:
    """The Budibase public-settings detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-137497"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-137497"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-137497"]


def testProcess_whenCustomCveListContainsPulpPythonCve_selectsIt() -> None:
    """The Pulp Python detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-126984"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-126984"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-126984"]


def testProcess_whenCustomCveListContainsVirtueMartCve_selectsIt() -> None:
    """The VirtueMart controller-fallback detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-133335"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-133335"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-133335"]


def testProcess_whenCustomCveListContainsTzPortfolioCve_selectsIt() -> None:
    """The TZ Portfolio detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-146801"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-146801"
    ]
    assert agent.exploits[0].metadata.cve_ids == [
        "CVE-2026-146801",
        "CVE-2026-146805",
    ]


def testProcess_whenCustomCveListContainsTzPortfolioPlusCve_selectsIt() -> None:
    """The second CVE selects the same TZ Portfolio detector."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-146805"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-146801"
    ]
    assert agent.exploits[0].metadata.cve_ids == [
        "CVE-2026-146801",
        "CVE-2026-146805",
    ]


def testProcess_whenCustomCveListContainsSeaweedfsCve_selectsIt() -> None:
    """The SeaweedFS SFTP detector survives the real custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-133464"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-133464"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-133464"]


def testProcess_whenCustomCveListContainsAvideoSortInjection_selectsIt() -> None:
    """The AVideo ORDER BY injection detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-145040"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-145040"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-145040"]


def testProcess_whenCustomCveListContainsAvideoRokuFeed_selectsIt() -> None:
    """The AVideo Roku-feed detector survives the real custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-145028"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-145028"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-145028"]


def testProcess_whenCustomCveListContainsChronoFrameCve_selectsIt() -> None:
    """The ChronoFrame secret-setting detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-145191"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-145191"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-145191"]


def _asteroid_with_scope(scope_urls_regex: str) -> asteroid_module.AsteroidAgent:
    """Build an AsteroidAgent whose ``scope_urls_regex`` arg is set, exercising __init__ wiring."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="scope_urls_regex",
                type="string",
                value=json.dumps(scope_urls_regex).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    return asteroid_module.AsteroidAgent(definition, settings)


def testProcess_whenLinkOutOfScope_runsNoExploit(
    scan_message_link: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    agent = _asteroid_with_scope(r"[a-zA-Z0-9]+://(www\.)?example\.com/?.*")
    exploit = mock.MagicMock()
    agent.exploits = [exploit]

    agent.process(scan_message_link)

    exploit.accept.assert_not_called()


@pytest.mark.usefixtures("agent_persist_mock")
def testProcess_whenLinkInScope_runsTheExploits(
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_link: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    agent = _asteroid_with_scope(r"[a-zA-Z0-9]+://(www\.)?google\.com/?.*")
    exploit = mock.MagicMock()
    exploit.accept.return_value = False
    agent.exploits = [exploit]

    agent.process(scan_message_link)

    exploit.accept.assert_called_once()


def testProcess_whenApiSchemaOutOfScope_runsNoExploit(
    scan_message_api_schema: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """An API schema is scoped by its endpoint_url, like a link is scoped by its url."""
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    agent = _asteroid_with_scope(r"[a-zA-Z0-9]+://(www\.)?example\.com/?.*")
    exploit = mock.MagicMock()
    agent.exploits = [exploit]

    agent.process(scan_message_api_schema)

    exploit.accept.assert_not_called()


@pytest.mark.usefixtures("agent_persist_mock")
def testProcess_whenApiSchemaInScope_runsTheExploits(
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_api_schema: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    agent = _asteroid_with_scope(r"[a-zA-Z0-9]+://(www\.)?api\.example\.com/?.*")
    exploit = mock.MagicMock()
    exploit.accept.return_value = False
    agent.exploits = [exploit]

    agent.process(scan_message_api_schema)

    exploit.accept.assert_called_once()


@pytest.mark.usefixtures("agent_persist_mock")
def testProcess_whenScopeSetAndAssetIsDomain_runsTheExploits(
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_domain_name: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A URL scope never constrains a domain asset: it carries no URL to match."""
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    agent = _asteroid_with_scope(r"[a-zA-Z0-9]+://(www\.)?example\.com/?.*")
    exploit = mock.MagicMock()
    exploit.accept.return_value = False
    agent.exploits = [exploit]

    agent.process(scan_message_domain_name)

    exploit.accept.assert_called_once()


def testInit_whenScopeRegexValid_compilesIt() -> None:
    agent = _asteroid_with_scope(r"[a-zA-Z0-9]+://(www\.)?example\.com/?.*")

    assert agent._scope_urls_re is not None
    assert agent._scope_urls_re.search("https://www.example.com/login") is not None


def testProcess_whenScopeRegexInvalid_runsNoExploitOnUrlAsset(
    scan_message_link: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """An invalid pattern fails closed: no URL asset is scanned."""
    mocker.patch("agent.reachability.is_target_reachable", return_value=True)
    agent = _asteroid_with_scope(r"(unclosed")
    exploit = mock.MagicMock()
    agent.exploits = [exploit]

    assert agent._scope_urls_re is None
    agent.process(scan_message_link)

    exploit.accept.assert_not_called()


def testAgent_whenAerospikeUdfGetCveRequested_loadsTheDetector() -> None:
    """The Aerospike udf-get traversal detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-55702"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-55702"]


def testAgent_whenAvideoPublicTokenCveRequested_loadsTheDetector() -> None:
    """The AVideo public-token detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-151497"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-151497"]


def testProcess_whenUdpSnmpPortTarget_stillRunsTheExploits(
    asteroid_agent_instance: asteroid_module.AsteroidAgent,
) -> None:
    """A UDP/161 target cannot answer the TCP reachability gate but must run."""
    scan_message = message.Message.from_data(
        "v3.asset.ip.v4.port.service",
        data={
            "host": "127.0.0.1",
            "mask": "32",
            "version": 4,
            "protocol": "udp",
            "port": 161,
            "service": "snmp",
        },
    )
    exploit = mock.MagicMock()
    exploit.accept.return_value = True
    exploit.check.return_value = []
    asteroid_agent_instance.exploits = [exploit]

    asteroid_agent_instance.process(scan_message)

    exploit.check.assert_called_once()


def testAgent_whenMcpAtlassianCveRequested_loadsTheDetector() -> None:
    """The mcp-atlassian SSE detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-152979", "CVE-2026-152951"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == [
        "CVE-2026-152979",
        "CVE-2026-152951",
    ]


def testAgent_whenMcpAtlassianSiblingCveRequested_loadsTheDetector() -> None:
    """The sibling mcp-atlassian CVE selects the same detector."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-152951"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert "CVE-2026-152951" in agent.exploits[0].metadata.cve_ids


def testAgent_whenShinyPythonCveRequested_loadsTheDetector() -> None:
    """The Shiny for Python WebSocket origin detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-123726"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-123726"]


def testAgent_whenOracle24ShellCveRequested_loadsTheDetector() -> None:
    """The Oracle24Shell detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-127507"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-127507"]


def testAgent_whenLabDashCveRequested_loadsTheDetector() -> None:
    """The lab-dash fallback-secret detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-155113"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-155113"]


def testAgent_whenWallosCveRequested_loadsTheDetector() -> None:
    """The Wallos exposed-database detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-156015"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-156015"]


def testAgent_whenGpt4FreeMcpCveRequested_loadsTheDetector() -> None:
    """The gpt4free MCP exposure detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-156570"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-156570"]


def testAgent_whenDaptinCveRequested_loadsTheDetector() -> None:
    """The Daptin Olric listener detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-156554"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-156554"]


def testAgent_whenMcpPythonInterpreterCveRequested_loadsTheDetector() -> None:
    """The mcp-python-interpreter exposure detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-155815"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-155815"]


def testAgent_whenLuceeCveRequested_loadsTheDetector() -> None:
    """The Lucee Admin.cfc missing-auth detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-157914"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-157914"]


def testAgent_whenDailyStockAnalysisCVERequested_loadsOnlyRequestedDetector() -> None:
    """The Daily Stock Analysis detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-158949"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert [exploit.metadata.reference for exploit in agent.exploits] == [
        "CVE-2026-158949"
    ]
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-158949"]


def testAgent_whenLocalContentShareCveRequested_loadsTheDetector() -> None:
    """The local-content-share /download traversal detector survives selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-159174"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-159174"]


def testAgent_whenKomodoApiKeyCveRequested_loadsTheDetector() -> None:
    """The Komodo Core API-key bypass detector survives custom_cve_list."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-158827"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-158827"]


def testAgent_whenSshpiperPasswordBypassCveRequested_loadsTheDetector() -> None:
    """The sshpiper password-bypass detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-160651"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-160651"]


def testAgent_whenNetScalerSamlCveRequested_loadsTheDetector() -> None:
    """The NetScaler SAML nFactor detector survives custom_cve_list selection."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
    settings = runtime_definitions.AgentSettings(
        key="agent/ostorlab/asteroid",
        bus_url="NA",
        bus_exchange_topic="NA",
        args=[
            utils_definitions.Arg(
                name="custom_cve_list",
                type="array",
                value=json.dumps(["CVE-2026-19490"]).encode(),
            )
        ],
        healthcheck_port=0,
        redis_url="redis://guest:guest@localhost:6379",
    )
    agent = asteroid_module.AsteroidAgent(definition, settings)

    assert len(agent.exploits) == 1
    assert agent.exploits[0].metadata.cve_ids == ["CVE-2026-19490"]
