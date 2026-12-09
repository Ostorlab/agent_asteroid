"""Asteroid Agent is designed to identify known exploitable vulnerabilities in a remote system. The agent expects a
message of type `v3.asset.ip.[v4,v6]`, `v3.asset.[domain_name,link]`, or `v3.asset.file.api_schema`, and emits back
messages of type `v3.report.vulnerability` with a technical report."""

import ipaddress
import logging
import re
from concurrent import futures

from ostorlab.agent import agent
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import agent_persist_mixin as persist_mixin
from ostorlab.agent.mixins import agent_report_vulnerability_mixin as vuln_mixin
from ostorlab.runtimes import definitions as runtime_definitions
from rich import logging as rich_logging

from agent import (
    definitions,
    exploits,
    exploits_registry,
    reachability,
    targets_preparer,
)

logging.basicConfig(
    format="%(message)s",
    datefmt="[%X]",
    level="INFO",
    force=True,
    handlers=[rich_logging.RichHandler(rich_tracebacks=True)],
)
logger = logging.getLogger(__name__)


def _check_target(
    exploit: definitions.Exploit, target: definitions.Target
) -> list[definitions.Vulnerability]:
    # Exploits run in one shared pool and their results are read in a single loop: an exception escaping one
    # exploit would abort that loop and drop the findings of every exploit not yet collected for the target.
    # Only the operational failures seen from exploits in production are caught: closed event loops, socket
    # descriptors past the `select()` limit, exhausted file descriptors and network errors. Anything else is a
    # programming error and propagates.
    try:
        if exploit.accept(target) is False:
            return []

        logger.info("Checking %s ...", target.host)
        return exploit.check(target)
    except (RuntimeError, ValueError, OSError):
        logger.exception(
            "Exploit `%s` failed on target `%s`.", type(exploit).__name__, target.host
        )
        return []


ASTEROID_AGENT_KEY = b"agent_asteroid_asset"


class AsteroidAgent(
    agent.Agent,
    vuln_mixin.AgentReportVulnMixin,
    persist_mixin.AgentPersistMixin,
):
    """Asteroid Agent is designed to identify known exploitable vulnerabilities in a remote system."""

    def __init__(
        self,
        agent_definition: agent_definitions.AgentDefinition,
        agent_settings: runtime_definitions.AgentSettings,
    ) -> None:
        """Initialize The Agent instance."""

        super().__init__(agent_definition, agent_settings)
        persist_mixin.AgentPersistMixin.__init__(self, agent_settings)

        exploits.import_all()

        self._skip_unreachable_targets: bool = (
            self.args.get("skip_unreachable_targets", True) is True
        )
        self._scope_urls_regex: str | None = self.args.get("scope_urls_regex")
        self._scope_urls_re: re.Pattern[str] | None = None
        if self._scope_urls_regex is not None:
            try:
                self._scope_urls_re = re.compile(self._scope_urls_regex)
            except re.error as error:
                # Compile once at startup: an invalid pattern must not crash every message. Fail closed so no
                # URL asset is scanned when the scope cannot be evaluated.
                logger.warning(
                    "Invalid scope_urls_regex %r: %s; no URL asset is considered in scope.",
                    self._scope_urls_regex,
                    error,
                )
        custom_cve_list: list[str] = self.args.get("custom_cve_list") or []

        self.exploits: list[definitions.Exploit] = []
        all_exploits = exploits_registry.ExploitsRegistry.values()

        if len(custom_cve_list) == 0:
            self.exploits = all_exploits
        else:
            result_exploit = set()

            cve_exploit_dict = {}
            for exploit in all_exploits:
                for cve in exploit.metadata.cve_ids:
                    cve_exploit_dict[cve] = exploit

            for cve in custom_cve_list:
                if cve in cve_exploit_dict:
                    result_exploit.add(cve_exploit_dict[cve])

            self.exploits = list(result_exploit)

    def _is_in_scope(self, message: m.Message) -> bool:
        """Whether the asset is within ``scope_urls_regex``.

        The scope constrains URL assets only (a link's ``url`` or an API schema's ``endpoint_url``). IP and domain
        assets carry no URL and are never constrained by it. When no scope is configured, every asset is in scope.
        """
        url = message.data.get("url") or message.data.get("endpoint_url")
        if url is None:
            return True
        if self._scope_urls_re is None:
            # A URL asset with a scope configured but no usable pattern: either none was set (in scope) or an
            # invalid one was already logged at startup (fail closed, out of scope).
            return self._scope_urls_regex is None
        # `re.search`, not `re.match`: a host pattern may match anywhere in the URL, e.g. `target\.test` in
        # `https://target.test/path`.
        return self._scope_urls_re.search(str(url)) is not None

    def _is_target_already_processed(self, message: m.Message) -> bool:
        """Checks if the target has already been processed before"""
        if (
            message.data.get("url") is not None
            or message.data.get("name") is not None
            or message.data.get("endpoint_url") is not None
        ):
            unicity_check_key = f"{message.data.get('url') or message.data.get('name') or message.data.get('endpoint_url')}"
            return self.set_is_member(key=ASTEROID_AGENT_KEY, value=unicity_check_key)

        if message.data.get("host") is not None:
            host = str(message.data.get("host"))
            mask = message.data.get("mask")
            if mask is not None:
                addresses = ipaddress.ip_network(f"{host}/{mask}", strict=False)
                return self.ip_network_exists(
                    key=ASTEROID_AGENT_KEY, ip_range=addresses
                )
            return self.set_is_member(key=ASTEROID_AGENT_KEY, value=host)
        logger.warning(f"Invalid message format\nmessage: {message}")
        return True

    def _mark_target_as_processed(self, message: m.Message) -> None:
        """Mark the target as processed"""
        if (
            message.data.get("url") is not None
            or message.data.get("name") is not None
            or message.data.get("endpoint_url") is not None
        ):
            unicity_check_key = f"{message.data.get('url') or message.data.get('name') or message.data.get('endpoint_url')}"
            self.set_add(ASTEROID_AGENT_KEY, unicity_check_key)
        elif message.data.get("host") is not None:
            host = str(message.data.get("host"))
            mask = message.data.get("mask")
            if mask is not None:
                addresses = ipaddress.ip_network(f"{host}/{mask}", strict=False)
                self.add_ip_network(key=ASTEROID_AGENT_KEY, ip_range=addresses)
            else:
                self.set_add(ASTEROID_AGENT_KEY, host)

    def process(self, message: m.Message) -> None:
        """Process messages of type `v3.asset.ip.[v4,v6]`, `v3.asset.[domain_name,link]`, or
        `v3.asset.file.api_schema` and performs a network scan. Once the scan is completed, it emits messages of type
        `v3.report.vulnerability` with the technical report.

        Args:
            message: message containing the asset to scan.
        """
        if self._is_in_scope(message) is False:
            logger.info(
                "%s is not in scope.",
                message.data.get("url") or message.data.get("endpoint_url"),
            )
            return
        if self._is_target_already_processed(message) is True:
            return
        logger.info("Preparing targets ...")
        targets = list(targets_preparer.prepare_targets(message))
        # Every exploit probes the target on its own, with its own timeouts and retries. A target that does not
        # answer would burn those on each of the exploits, so it is dropped once, upfront.
        if self._skip_unreachable_targets is True:
            reachable_targets = reachability.filter_reachable_targets(targets)
            skipped_hosts = [t.host for t in targets if t not in reachable_targets]
            if len(skipped_hosts) > 0:
                logger.warning("Skipping unreachable targets `%s`.", skipped_hosts)
            targets = reachable_targets
        with futures.ThreadPoolExecutor() as executor:
            targets_checks = [
                executor.submit(_check_target, exploit, target)
                for target in targets
                for exploit in self.exploits
            ]
            for target_vulnz in futures.as_completed(targets_checks):
                if len(target_vulnz.result()) == 0:
                    continue
                logger.info("Found %d vulnerabilities", len(target_vulnz.result()))
                for vulnerability in target_vulnz.result():
                    self.report_vulnerability(
                        entry=vulnerability.entry,
                        risk_rating=vulnerability.risk_rating,
                        vulnerability_location=vulnerability.vulnerability_location,
                        dna=vulnerability.dna,
                        technical_detail=vulnerability.technical_detail,
                    )

        self._mark_target_as_processed(message)


if __name__ == "__main__":
    logger.info("starting agent ...")
    AsteroidAgent.main()
