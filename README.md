<h1 align="center">Agent Asteroid</h1>

<p align="center">
<img src="https://img.shields.io/badge/License-Apache_2.0-brightgreen.svg">
<img src="https://img.shields.io/github/languages/top/ostorlab/agent_asteroid">
<img src="https://img.shields.io/github/stars/ostorlab/agent_asteroid">
<img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg">
</p>

**Agent Asteroid is an open-source scanner for known, remotely exploitable vulnerabilities.**
It checks internet-facing IP addresses, domains and links for the products and
versions associated with those vulnerabilities, using read-only, non-destructive
probes that do not change appliance configuration or application data. It is also one of the
scanners in the [Ostorlab KEV agent group](https://github.com/Ostorlab/KEV),
which adds Nuclei, Tsunami, Nmap and Metasploit coverage.

A credential-bypass check that confirms a public in-product secret is accepted
submits only locally minted bearer tokens for a fabricated identity to
non-sensitive identity or RBAC endpoints. A detector that proves an elevated
role mints that role's claims (for example `roles: [public, admin]` with
`options.showSettings: true`) and exercises them only against the identity
endpoint and a non-existent-resource lookup that cannot succeed; it never
performs an administrative action. Default-credential checks, such as the
MLflow CVE-2026-2635 detector, read the affected account's own metadata and
document that in their module. The
separate CVE-2026-76504 authentication-bypass check submits a random synthetic
login to the documented encoded login path to prove the bypass; it stores no
token or cookie, reads only the session's
own role document, and changes no configuration.

| Coverage | Count |
| --- | ---: |
| **Total** | **683** | **85** | **768** |

<details><summary><b>2026 — 449 CVEs</b></summary>
