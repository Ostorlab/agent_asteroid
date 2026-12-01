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
| CVEs checked automatically during an `oxo` scan | 641 |
| Additional CVEs assessed from owner-supplied inventory | 85 |
| **Unique CVEs covered** | **726** |
| Ruby GHSA assessments (CVE assignment pending) | 3 |
| Non-CVE exposure checks | 4 |

_Coverage snapshot: 1 December 2026._

Counts deduplicate CVE IDs from the registered remote detectors and inventory
assessors. The 95 inventory CVEs overlap 10 remote CVEs, leaving 85 inventory-only
CVEs. Separate CVE IDs for the same flaw are counted separately.

A finding means the observed evidence matches a known-vulnerable condition. A
clean scan does not prove a target is patched: backports, hotfixes,
configuration and authenticated-only checks can require local verification.

## What it detects

- **Remote checks (641 CVEs).** Version, banner, metadata and behaviour checks
  for exposed services: web applications, VPNs, firewalls, mail servers,
  databases, network appliances and developer tools.
- **Offline inventory assessments (95 CVEs: 85 inventory-only and 10 also covered remotely).**
  `python -m agent.utils.inventory` assesses normalized evidence supplied by the
  owner, including runtime configuration that remote metadata cannot establish.
  It makes no network requests. Overlapping CVEs are counted once in the unique total.
- **Ruby GHSA inventory assessments (3).** Native CRuby/Onigmo regexp bugs
  have separate advisory identities while upstream CVE assignment is pending.
  These do not change the CVE totals above.
- **Non-CVE exposure checks (4).** Unauthenticated ADB, the Docker Registry API,
  the Jetpack contact-form data exposure, and the RabbitMQ management OAuth2
  token-endpoint proxy (GHSA-cfvg-5q96-8mhm).

The ten CVEs covered by both modes are:

- Log4Shell (CVE-2021-44228)
- Spring4Shell (CVE-2022-22965)
- Text4Shell (CVE-2022-42889)
- PHP2Shell (CVE-2026-109618 and CVE-2026-109619)
- React2Shell (CVE-2025-55182)
- Brotli/Node2Shell (CVE-2026-111497)
- Java4Shell (CVE-2026-114938)
- PHP Core (CVE-2026-115560)
- GreaterWMS (CVE-2026-130867)

See [Java4Shell coverage](docs/shell-java4shell-coverage.md) for trusted JVM
inventory, hardware prerequisites and short-lived remote observations.

Each detector owns its prerequisites and limitations in its module. Positive
results that cannot confirm exploitability say so explicitly.

## How to use it

### Install and run

```shell
pip install -U ostorlab
oxo scan run --install --agent agent/ostorlab/asteroid ip 8.8.8.8
```

Scan a domain or a link:

```shell
oxo scan run --install --agent agent/ostorlab/asteroid domain-name example.com
oxo scan run --install --agent agent/ostorlab/asteroid link --url https://example.com --method GET
```

### Run selected CVEs

Pass `custom_cve_list` as a JSON array. If it is omitted, every detector runs.

```shell
oxo scan run --install --agent agent/ostorlab/asteroid \
  --arg 'custom_cve_list:["CVE-2026-71495","CVE-2026-123201"]' ip 8.8.8.8
```

### Assess an offline inventory

For CVEs that need configuration or deployment evidence, supply a normalized
inventory JSON. The assessor makes no network requests and executes no target
code.

```shell
python -m agent.utils.inventory inventory.json
```

Example input:

```json
[
  {
    "product": "GitLab EE",
    "version": "19.4.2",
    "deployment": "self-managed"
  },
  {
    "product": "Envoy",
    "version": "1.39.2",
    "brotli_decompressor_enabled": true
  }
]
```

PHP2Shell, React2Shell and Brotli/Node2Shell also accept owner-supplied runtime and
resolved-package records. Exact products, branch bounds and optional effective
prerequisites are documented in [Shell runtime coverage](docs/shell-runtime-coverage.md).
Affected runtime/package versions alone can report `potential_exposure`, with
reachability and patch provenance unconfirmed. Optional `verified_fixed_cves`
lists identify owner-verified fixes per CVE; a fix for one PHP CVE does not clear
the other two. Offline assessment does not collect or verify this evidence.

Native Ruby/Onigmo records also receive three independent GHSA assessments.
Engine identity, release bounds, selective backports and compilation reachability
are documented in [Ruby regexp coverage](docs/shell-ruby-coverage.md). Ruby results
have empty `cve_ids` and an `advisory_ids` field; existing CVE-only JSON retains
its original four keys. The GitLab CVE assessments retain their product bounds.

Missing or ambiguous required prerequisites produce `inconclusive`. `not_matched`
applies only to that check, not to the system's overall security. See
[the CVE coverage notes](#coverage-notes) for limitations.

### Read the results

```shell
oxo scan list
oxo vulnz list -s <scan-id>
oxo vulnz describe -v <vuln-id>
```

### Build from source

1. Install `oxo`:

   ```shell
   pip3 install ostorlab
   ```

2. Clone the repository:

   ```shell
   git clone https://github.com/Ostorlab/agent_asteroid.git && cd agent_asteroid
   ```

3. Build the agent image:

   ```shell
   oxo agent build --file=ostorlab.yaml
   ```

   Pass `--organization` to set the organisation. It is empty by default.

4. Run the agent:

   ```shell
   oxo scan run --agent agent//asteroid ip 8.8.8.8
   oxo scan run --agent agent/[ORGANIZATION]/asteroid ip 8.8.8.8
   ```

## Coverage

### Ruby advisories awaiting CVE assignment

These trusted-inventory assessments are additional to the CVE totals.

| Advisory | What is assessed | Mode |
| --- | --- | --- |
| [GHSA-gfj3-8wj9-qx8p](agent/exploits/ruby_regex.py) | Native Ruby regexp parser double free | Offline inventory |
| [GHSA-22mf-ggw7-pxfx](agent/exploits/ruby_regex.py) | Native Ruby compiled-pattern size overflow | Offline inventory |
| [GHSA-qm4g-8pfh-6996](agent/exploits/ruby_regex.py) | Native Ruby regexp internal-ID overflow | Offline inventory |

See [Ruby regexp coverage](docs/shell-ruby-coverage.md) for upstream sources and boundaries.

### Detected CVEs

The table combines the 641 remote checks with the 85 inventory-only assessments:
**726 unique CVEs**. `Remote` runs during an `oxo` scan; `Offline inventory`
runs through `python -m agent.utils.inventory`. `Remote + inventory` and
`Remote SBOM / offline inventory` support both modes. Remote SBOM checks
require the exposed Actuator `/actuator/sbom/application` endpoint.

| Year | Remote | Inventory only | Total |
| --- | ---: | ---: | ---: |
| 2026 | 344 | 63 | 407 |
| 2025 | 97 | 11 | 108 |
| 2024 | 101 | 4 | 105 |
| 2023 | 31 | 2 | 33 |
| 2022 | 12 | 2 | 14 |
| 2021 | 13 | 1 | 14 |
| 2020 | 4 | 1 | 5 |
| 2019 | 9 | 1 | 10 |
| 2018 | 11 | 0 | 11 |
| 2017 | 6 | 0 | 6 |
| 2016 | 3 | 0 | 3 |
| 2015 | 2 | 0 | 2 |
| 2014 | 5 | 0 | 5 |
| 2012 | 1 | 0 | 1 |
| 2010 | 2 | 0 | 2 |
| **Total** | **641** | **85** | **726** |

<details><summary><b>2026 — 407 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2026-0263](agent/exploits/cve_2026_0263.py) | PAN-OS IKEv2 CVE-2026-0263 | Offline inventory |
| [CVE-2026-0264](agent/exploits/cve_2026_0264.py) | PAN-OS DNS CVE-2026-0264 | Offline inventory |
| [CVE-2026-0265](agent/exploits/cve_2026_0265.py) | PAN-OS CAS CVE-2026-0265 | Offline inventory |
| [CVE-2026-0288](agent/exploits/cve_2026_0288.py) | PAN-OS Terminal Server Agent CVE-2026-0288 | Offline inventory |
| [CVE-2026-0300](agent/exploits/cve_2026_0300.py) | PAN-OS Authentication Portal CVE-2026-0300 | Offline inventory |
| [CVE-2026-0310](agent/exploits/cve_2026_0310.py) | PAN-OS XML-processing CVE-2026-0310 | Offline inventory |
| [CVE-2026-0545](agent/exploits/cve_2026_0545.py) | MLflow CVE-2026-0545 job authentication bypass | Remote |
| [CVE-2026-0650](agent/exploits/cve_2026_0650.py) | OpenFlagr CVE-2026-0650 authentication bypass | Remote |
| [CVE-2026-0768](agent/exploits/cve_2026_0768.py) | Langflow <= 1.2.x unauthenticated remote code execution via validate_code (CVE-2026-0768) | Remote |
| [CVE-2026-0920](agent/exploits/wordpress_readme_2026.py) | LA-Studio Element Kit for Elementor (CVE-2026-0920) | Remote |
| [CVE-2026-0926](agent/exploits/wordpress_readme_2026.py) | Prodigy Commerce (CVE-2026-0926) | Remote |
| [CVE-2026-1207](agent/exploits/cve_2026_1207.py) | Django GIS raster error-based SQL injection (CVE-2026-1207) | Remote |
| [CVE-2026-1306](agent/exploits/wordpress_readme_2026.py) | midi-Synth (CVE-2026-1306) | Remote |
| [CVE-2026-1357](agent/exploits/wordpress_readme_2026.py) | WPvivid Backup & Migration (CVE-2026-1357) | Remote |
| [CVE-2026-1405](agent/exploits/wordpress_readme_2026.py) | Slider Future (CVE-2026-1405) | Remote |
| [CVE-2026-1492](agent/exploits/wordpress_readme_2026.py) | User Registration & Membership (CVE-2026-1492) | Remote |
| [CVE-2026-1581](agent/exploits/cve_2026_1581.py) | wpForo Forum WordPress plugin unauthenticated SQL injection (CVE-2026-1581) | Remote |
| [CVE-2026-1603](agent/exploits/cve_2026_1603.py) | Ivanti EPM RemoteControlAuth authentication bypass (CVE-2026-1603) | Remote |
| [CVE-2026-1830](agent/exploits/wordpress_readme_2026.py) | Quick Playground (CVE-2026-1830) | Remote |
| [CVE-2026-1980](agent/exploits/wordpress_readme_2026.py) | WPBookit (CVE-2026-1980) | Remote |
| [CVE-2026-2413](agent/exploits/cve_2026_2413.py) | Ally - Web Accessibility & Usability WordPress plugin unauthenticated SQL injection (CVE-2026-2413) | Remote |
| [CVE-2026-2416](agent/exploits/wordpress_readme_2026.py) | Geo Mashup (CVE-2026-2416) | Remote |
| [CVE-2026-2635](agent/exploits/cve_2026_2635.py) | MLflow default administrator credential permits account read access | Remote |
| [CVE-2026-2699](agent/exploits/cve_2026_2699.py) | ShareFile configuration exposure | Remote |
| [CVE-2026-3055](agent/exploits/cve_2026_3055.py) | NetScaler SAML IDP memory overread (CVE-2026-3055) | Remote |
| [CVE-2026-3296](agent/exploits/wordpress_readme_2026.py) | Everest Forms – Contact Form, Payment Form, Quiz, Survey & Custom Form Builder (CVE-2026-3296) | Remote |
| [CVE-2026-3326](agent/exploits/cve_2026_3326.py) | XStore WordPress theme SQL injection (CVE-2026-3326) | Remote |
| [CVE-2026-3584](agent/exploits/wordpress_readme_2026.py) | Kali Forms (CVE-2026-3584) | Remote |
| [CVE-2026-3593](agent/exploits/cve_2026_3593.py) | BIND DoH assessment; no memory-corruption probe | Offline inventory |
| [CVE-2026-3630](agent/exploits/cve_2026_3630.py) | CVE-2026-3630 | Offline inventory |
| [CVE-2026-3844](agent/exploits/wordpress_readme_2026.py) | Breeze Cache (CVE-2026-3844) | Remote |
| [CVE-2026-3891](agent/exploits/wordpress_readme_2026.py) | Pix for WooCommerce (CVE-2026-3891) | Remote |
| [CVE-2026-4020](agent/exploits/cve_2026_4020.py) | Gravity SMTP information exposure | Remote |
| [CVE-2026-4060](agent/exploits/wordpress_readme_2026.py) | Geo Mashup (CVE-2026-4060) | Remote |
| [CVE-2026-4257](agent/exploits/wordpress_readme_2026.py) | Contact Form by Supsystic (CVE-2026-4257) | Remote |
| [CVE-2026-4800](agent/exploits/cve_2026_4800.py) | assessment of lodash template imports, without target I/O | Offline inventory |
| [CVE-2026-4858](agent/exploits/cve_2026_4858.py) | Mattermost CVE-2026-4858 (advertised release) | Remote |
| [CVE-2026-5430](agent/exploits/cve_2026_5430.py) | WSO2 API Manager JWT algorithm authentication bypass (CVE-2026-5430) | Remote |
| [CVE-2026-6516](agent/exploits/cve_2026_6516.py) | CVE-2026-6516 | Offline inventory |
| [CVE-2026-6875](agent/exploits/cve_2026_6875.py) | ServiceNow remote code execution | Remote |
| [CVE-2026-7873](agent/exploits/cve_2026_7873.py) | Langflow CVE-2026-7873 code-validation RCE | Remote |
| [CVE-2026-8024](agent/exploits/cve_2026_8024.py) | CVE-2026-8024 | Offline inventory |
| [CVE-2026-8037](agent/exploits/cve_2026_8037.py) | Progress ADC LoadMaster unauthenticated OS command injection (CVE-2026-8037) | Remote |
| [CVE-2026-8054](agent/exploits/cve_2026_8054.py) | dotCMS Core Publish Audit API unauthenticated blind SQL injection (CVE-2026-8054) | Remote |
| [CVE-2026-8181](agent/exploits/wordpress_readme_2026.py) | Burst Statistics – Privacy-Friendly WordPress Analytics (Google Analytics Alternative) (CVE-2026-8181) | Remote |
| [CVE-2026-8364](agent/exploits/cve_2026_8364.py) | assessment of Triofox Server Agent CVE-2026-8364 | Offline inventory |
| [CVE-2026-8644](agent/exploits/cve_2026_8644.py) | CVE-2026-8644 | Offline inventory |
| [CVE-2026-8713](agent/exploits/cve_2026_8713.py) | Avada Builder assessment for CVE-2026-8713; no remote probe | Offline inventory |
| [CVE-2026-8763](agent/exploits/cve_2026_8763.py) | assessment of CVE-2026-8763; no remote detector or target I/O | Offline inventory |
| [CVE-2026-9006](agent/exploits/cve_2026_9006.py) | CVE-2026-9006 | Offline inventory |
| [CVE-2026-9082](agent/exploits/cve_2026_9082.py) | Drupal core anonymous PostgreSQL SQL injection (CVE-2026-9082) | Remote |
| [CVE-2026-9103](agent/exploits/cve_2026_9103.py) | Langflow CVE-2026-9103 auto-login token issuance | Remote |
| [CVE-2026-9198](agent/exploits/cve_2026_9198.py) | IBM Langflow unauthenticated remote code execution (CVE-2026-9198) | Remote |
| [CVE-2026-9290](agent/exploits/wordpress_readme_2026.py) | WP User Manager – User Profile Builder & Membership (CVE-2026-9290) | Remote |
| [CVE-2026-9319](agent/exploits/cve_2026_9319.py) | CVE-2026-9319 | Offline inventory |
| [CVE-2026-9848](agent/exploits/wordpress_readme_2026.py) | Customer Support Ticket System & Helpdesk (CVE-2026-9848) | Remote |
| [CVE-2026-10520](agent/exploits/cve_2026_10520.py) | Ivanti Sentry unauthenticated OS command injection (CVE-2026-10520) | Remote |
| [CVE-2026-10580](agent/exploits/wordpress_readme_2026.py) | Hippoo Mobile App for WooCommerce (CVE-2026-10580) | Remote |
| [CVE-2026-11374](agent/exploits/cve_2026_11374.py) | AD360 predictable SSO tickets | Offline inventory |
| [CVE-2026-11387](agent/exploits/wordpress_readme_2026.py) | SMS Alert (CVE-2026-11387) | Remote |
| [CVE-2026-11541](agent/exploits/cve_2026_11541.py) | CVE-2026-11541 | Offline inventory |
| [CVE-2026-11546](agent/exploits/cve_2026_11546.py) | CVE-2026-11546 | Offline inventory |
| [CVE-2026-11714](agent/exploits/cve_2026_11714.py) | CVE-2026-11714 | Offline inventory |
| [CVE-2026-12227](agent/exploits/cve_2026_12227.py) | Visual Composer Website Builder <= 45.16.0 unauthenticated local file inclusion (CVE-2026-12227) | Remote |
| [CVE-2026-12394](agent/exploits/wordpress_readme_2026.py) | MemberGlut (CVE-2026-12394) | Remote |
| [CVE-2026-12741](agent/exploits/cve_2026_12741.py) | WP Fast Total Search SQL injection (CVE-2026-12741) | Remote |
| [CVE-2026-13001](agent/exploits/wordpress_readme_2026.py) | Podlove Podcast Publisher (CVE-2026-13001) | Remote |
| [CVE-2026-14446](agent/exploits/cve_2026_14446.py) | CVE-2026-14446 | Offline inventory |
| [CVE-2026-14483](agent/exploits/wordpress_readme_2026.py) | Realtyna Organic IDX plugin + WPL Real Estate (CVE-2026-14483) | Remote |
| [CVE-2026-14525](agent/exploits/cve_2026_14525.py) | CVE-2026-14525 | Offline inventory |
| [CVE-2026-15015](agent/exploits/wordpress_readme_2026.py) | MountDev AI MCP Connector for WordPress (CVE-2026-15015) | Remote |
| [CVE-2026-15176](agent/exploits/cve_2026_15176.py) | NGINX alias/rewrite CVE-2026-15176 | Offline inventory |
| [CVE-2026-15826](agent/exploits/wordpress_readme_2026.py) | User Profile Builder (CVE-2026-15826) | Remote |
| [CVE-2026-16184](agent/exploits/cve_2026_16184.py) | CVE-2026-16184 | Offline inventory |
| [CVE-2026-16627](agent/exploits/cve_2026_16627.py) | GitLab CI job-modal CVE-2026-16627 | Offline inventory |
| [CVE-2026-18315](agent/exploits/wordpress_readme_2026.py) | TrueBooker (CVE-2026-18315) | Remote |
| [CVE-2026-19089](agent/exploits/wordpress_readme_2026.py) | Product Input Fields for WooCommerce (CVE-2026-19089) | Remote |
| [CVE-2026-19092](agent/exploits/wordpress_readme_2026.py) | Tutor LMS (CVE-2026-19092) | Remote |
| [CVE-2026-19598](agent/exploits/cve_2026_19598.py) | Pods - Custom Content Types and Fields (CVE-2026-19598) | Remote |
| [CVE-2026-19632](agent/exploits/wordpress_readme_2026.py) | TranslatePress (CVE-2026-19632) | Remote |
| [CVE-2026-19868](agent/exploits/cve_2026_19868.py) | SonicWall SonicOS SSLVPN SAML Authentication Bypass (SNWLID-2026-0014 / CVE-2026-19868) | Remote |
| [CVE-2026-20045](agent/exploits/cve_2026_20045.py) | CVE-2026-20045 CUCM-family owner inventory; no HTTP probes | Offline inventory |
| [CVE-2026-20079](agent/exploits/cve_2026_20079.py) | Cisco Secure Firewall Management Center authentication bypass (CVE-2026-20079) | Remote |
| [CVE-2026-20093](agent/exploits/cve_2026_20093.py) | Cisco IMC CVE-2026-20093 owner inventory; no password requests | Offline inventory |
| [CVE-2026-20127](agent/exploits/cve_2026_20127.py) | Cisco Catalyst SD-WAN CVE-2026-20127 | Remote |
| [CVE-2026-20131](agent/exploits/cve_2026_20131.py) | Cisco Secure FMC CVE-2026-20131 | Remote |
| [CVE-2026-20160](agent/exploits/cve_2026_20160.py) | assessment for Cisco SSM On-Prem CVE-2026-20160 | Offline inventory |
| [CVE-2026-20253](agent/exploits/cve_2026_20253.py) | Splunk unauthenticated PostgreSQL recovery endpoint (CVE-2026-20253) | Remote |
| [CVE-2026-20896](agent/exploits/cve_2026_20896.py) | Gitea Docker proxy authentication | Offline inventory |
| [CVE-2026-21445](agent/exploits/cve_2026_21445.py) | Langflow CVE-2026-21445 monitoring authentication bypass | Remote |
| [CVE-2026-21589](agent/exploits/cve_2026_21589.py) | Unauthenticated arbitrary file read in Atlassian Data Center static resources | Remote |
| [CVE-2026-21643](agent/exploits/cve_2026_21643.py) | Fortinet FortiClient EMS CVE-2026-21643 | Remote |
| [CVE-2026-21858](agent/exploits/cve_2026_21858.py) | n8n CVE-2026-21858 unauthenticated file access | Remote |
| [CVE-2026-21877](agent/exploits/cve_2026_21877.py) | n8n CVE-2026-21877 authenticated RCE | Remote |
| [CVE-2026-22557](agent/exploits/cve_2026_22557.py) | UniFi Network Application path traversal (CVE-2026-22557) | Remote |
| [CVE-2026-22769](agent/exploits/cve_2026_22769.py) | CVE-2026-22769 Dell RecoverPoint for Virtual Machines hardcoded credentials | Remote |
| [CVE-2026-22778](agent/exploits/cve_2026_22778.py) | vLLM CVE-2026-22778 video-processing RCE chain | Remote |
| [CVE-2026-23696](agent/exploits/cve_2026_23696.py) | Windmill CVE-2026-23696 folder SQL injection | Remote |
| [CVE-2026-23760](agent/exploits/cve_2026_23760.py) | SmarterTools SmarterMail CVE-2026-23760 | Remote |
| [CVE-2026-24061](agent/exploits/cve_2026_24061.py) | CVE-2026-24061 GNU Inetutils telnetd | Remote |
| [CVE-2026-24207](agent/exploits/cve_2026_24207.py) | NVIDIA Triton Inference Server authentication bypass on the model index (CVE-2026-24207) | Remote |
| [CVE-2026-24423](agent/exploits/cve_2026_24423.py) | SmarterTools SmarterMail CVE-2026-24423 | Remote |
| [CVE-2026-24898](agent/exploits/cve_2026_24898.py) | OpenEMR CVE-2026-24898 MedEx token disclosure | Remote |
| [CVE-2026-25512](agent/exploits/cve_2026_25512.py) | Group-Office CVE-2026-25512 TNEF command injection | Remote |
| [CVE-2026-25939](agent/exploits/cve_2026_25939.py) | FUXA scheduler authorization bypass (CVE-2026-25939) | Remote |
| [CVE-2026-26217](agent/exploits/cve_2026_26217.py) | Crawl4AI Docker API < 0.8.0 unauthenticated local file inclusion via file:// URL (CVE-2026-26217) | Remote |
| [CVE-2026-26980](agent/exploits/cve_2026_26980.py) | Ghost CMS Content API blind SQL injection (CVE-2026-26980) | Remote |
| [CVE-2026-27174](agent/exploits/cve_2026_27174.py) | MajorDoMo admin console unauthenticated remote code execution (CVE-2026-27174) | Remote |
| [CVE-2026-27464](agent/exploits/cve_2026_27464.py) | Metabase CVE-2026-27464 notification template evaluation | Remote |
| [CVE-2026-27604](agent/exploits/cve_2026_27604.py) | FOSSBilling /api/system/* authorization bypass (CVE-2026-27604) | Remote |
| [CVE-2026-27771](agent/exploits/cve_2026_27771.py) | Gitea CVE-2026-27771 POTENTIAL EXPOSURE | Remote |
| [CVE-2026-27944](agent/exploits/cve_2026_27944.py) | Nginx UI backup disclosure | Remote |
| [CVE-2026-28323](agent/exploits/cve_2026_28323.py) | SAML applicability for Web Help Desk CVE-2026-28323 | Offline inventory |
| [CVE-2026-29000](agent/exploits/cve_2026_29000.py) | assessment of pac4j-jwt CVE-2026-29000, without target I/O | Offline inventory |
| [CVE-2026-29059](agent/exploits/cve_2026_29059.py) | Windmill job-log path traversal | Remote |
| [CVE-2026-29145](agent/exploits/cve_2026_29145.py) | Tomcat OCSP CVE-2026-29145 | Offline inventory |
| [CVE-2026-32710](agent/exploits/cve_2026_32710.py) | MariaDB JSON_SCHEMA_VALID memory corruption | Remote |
| [CVE-2026-33017](agent/exploits/cve_2026_33017.py) | Langflow CVE-2026-33017 | Remote |
| [CVE-2026-33032](agent/exploits/cve_2026_33032.py) | Nginx UI unauthenticated MCP message endpoint (CVE-2026-33032) | Remote |
| [CVE-2026-33466](agent/exploits/cve_2026_33466.py) | Logstash GeoIP CVE-2026-33466 (advertised release) | Remote |
| [CVE-2026-33725](agent/exploits/cve_2026_33725.py) | Metabase CVE-2026-33725 Enterprise serialization import code execution | Remote |
| [CVE-2026-34156](agent/exploits/cve_2026_34156.py) | NocoBase CVE-2026-34156 workflow sandbox escape | Remote |
| [CVE-2026-34908](agent/exploits/cve_2026_34908.py) | UniFi OS path-traversal authentication bypass (CVE-2026-34908) | Remote |
| [CVE-2026-34976](agent/exploits/cve_2026_34976.py) | Dgraph CVE-2026-34976 restoreTenant authorization bypass | Remote |
| [CVE-2026-35616](agent/exploits/cve_2026_35616.py) | Fortinet FortiClient EMS CVE-2026-35616 | Remote |
| [CVE-2026-39339](agent/exploits/cve_2026_39339.py) | ChurchCRM API authentication-middleware substring bypass (CVE-2026-39339) | Remote |
| [CVE-2026-39364](agent/exploits/cve_2026_39364.py) | Vite dev server .env raw-query file read (CVE-2026-39364) | Remote |
| [CVE-2026-39468](agent/exploits/wordpress_readme_2026.py) | Meta Box – WordPress Custom Fields Framework (CVE-2026-39468) | Remote |
| [CVE-2026-39813](agent/exploits/cve_2026_39813.py) | Fortinet FortiSandbox JRPC path-traversal authentication bypass (CVE-2026-39813) | Remote |
| [CVE-2026-40281](agent/exploits/cve_2026_40281.py) | Gotenberg CVE-2026-40281 ExifTool argument injection | Remote |
| [CVE-2026-40887](agent/exploits/cve_2026_40887.py) | Vendure Shop API SQL injection (CVE-2026-40887) | Remote |
| [CVE-2026-41428](agent/exploits/cve_2026_41428.py) | Budibase authenticated-middleware regex bypass via query string (CVE-2026-41428) | Remote |
| [CVE-2026-41492](agent/exploits/cve_2026_41492.py) | Dgraph CVE-2026-41492 admin token disclosure | Remote |
| [CVE-2026-41940](agent/exploits/cve_2026_41940.py) | cPanel & WHM CVE-2026-41940 POTENTIAL EXPOSURE | Remote |
| [CVE-2026-42055](agent/exploits/cve_2026_42055.py) | NGINX upstream CVE-2026-42055 | Offline inventory |
| [CVE-2026-42208](agent/exploits/cve_2026_42208.py) | LiteLLM bearer-token SQL injection (CVE-2026-42208) | Remote |
| [CVE-2026-42530](agent/exploits/cve_2026_42530.py) | NGINX HTTP/3 CVE-2026-42530 | Offline inventory |
| [CVE-2026-42533](agent/exploits/cve_2026_42533.py) | NGINX map/regex CVE-2026-42533 | Offline inventory |
| [CVE-2026-42569](agent/exploits/cve_2026_42569.py) | phpVMS < 7.0.6 unauthenticated access to legacy importer (CVE-2026-42569) | Remote |
| [CVE-2026-42589](agent/exploits/cve_2026_42589.py) | Gotenberg CVE-2026-42589 ExifTool metadata-key injection | Remote |
| [CVE-2026-42647](agent/exploits/wordpress_readme_2026.py) | JoomSport (CVE-2026-42647) | Remote |
| [CVE-2026-42796](agent/exploits/cve_2026_42796.py) | Arelle CVE-2026-42796 remote plugin loading | Remote |
| [CVE-2026-42945](agent/exploits/cve_2026_42945.py) | NGINX rewrite CVE-2026-42945 | Offline inventory |
| [CVE-2026-44262](agent/exploits/cve_2026_44262.py) | Scramble Laravel documentation RCE (CVE-2026-44262) | Remote |
| [CVE-2026-44338](agent/exploits/cve_2026_44338.py) | PraisonAI legacy API authentication bypass (CVE-2026-44338) | Remote |
| [CVE-2026-44343](agent/exploits/cve_2026_44343.py) | WGDashboard < 4.3.2 unauthenticated path traversal to arbitrary file read (CVE-2026-44343) | Remote |
| [CVE-2026-45674](agent/exploits/cve_2026_45674.py) | assessment of Netty DNS CVE-2026-45674, without target I/O | Offline inventory |
| [CVE-2026-45695](agent/exploits/cve_2026_45695.py) | Kopia CVE-2026-45695 SSH command injection | Remote |
| [CVE-2026-46339](agent/exploits/cve_2026_46339.py) | 9Router CVE-2026-46339 MCP command execution | Remote |
| [CVE-2026-46442](agent/exploits/cve_2026_46442.py) | Flowise CVE-2026-46442 authenticated Custom Function RCE | Remote |
| [CVE-2026-48313](agent/exploits/cve_2026_48313.py) | Adobe ColdFusion FILEIO path traversal (CVE-2026-48313) | Remote |
| [CVE-2026-48360](agent/exploits/cve_2026_48360.py) | assessment of Adobe Connect clients, CVE-2026-48360 | Offline inventory |
| [CVE-2026-48558](agent/exploits/cve_2026_48558.py) | SimpleHelp CVE-2026-48558 OIDC bypass | Remote |
| [CVE-2026-49352](agent/exploits/cve_2026_49352.py) | 9Router hardcoded fallback JWT secret authentication bypass (CVE-2026-49352) | Remote |
| [CVE-2026-49772](agent/exploits/wordpress_readme_2026.py) | The Events Calendar (CVE-2026-49772) | Remote |
| [CVE-2026-49777](agent/exploits/cve_2026_49777.py) | Product Slider Pro for WooCommerce < 3.5.4 supply-chain backdoor remote code execution (CVE-2026-49777) | Remote |
| [CVE-2026-49869](agent/exploits/cve_2026_49869.py) | Kestra OSS CVE-2026-49869 | Remote |
| [CVE-2026-50751](agent/exploits/cve_2026_50751.py) | Check Point Quantum Security Gateway CVE-2026-50751 | Remote |
| [CVE-2026-52715](agent/exploits/wordpress_readme_2026.py) | GEO my WordPress (CVE-2026-52715) | Remote |
| [CVE-2026-53576](agent/exploits/cve_2026_53576.py) | Kestra OSS CVE-2026-53576 authentication bypass/RCE | Remote |
| [CVE-2026-53753](agent/exploits/cve_2026_53753.py) | Crawl4AI CVE-2026-53753 computed-field sandbox escape | Remote |
| [CVE-2026-53998](agent/exploits/cve_2026_53998.py) | Arize Phoenix unauthenticated format-string injection in applyChatTemplate (CVE-2026-53998) | Remote |
| [CVE-2026-54069](agent/exploits/cve_2026_54069.py) | SiYuan CVE-2026-54069 extension-origin authentication bypass | Remote |
| [CVE-2026-54836](agent/exploits/wordpress_readme_2026.py) | YMC Filter / Filter & Grids (CVE-2026-54836) | Remote |
| [CVE-2026-55040](agent/exploits/cve_2026_55040.py) | Microsoft SharePoint Server JWT authentication bypass (CVE-2026-55040) | Remote |
| [CVE-2026-55450](agent/exploits/cve_2026_55450.py) | Langflow CVE-2026-55450 unauthenticated upload | Remote |
| [CVE-2026-55508](agent/exploits/cve_2026_55508.py) | [Wavelog unauthenticated SQL injection via POST /oqrs/search_log](docs/wavelog-2026-55508.md) | Remote |
| [CVE-2026-56062](agent/exploits/cve_2026_56062.py) | Quotes llama WordPress SQL injection (CVE-2026-56062) | Remote |
| [CVE-2026-56265](agent/exploits/cve_2026_56265.py) | Crawl4AI CVE-2026-56265 default JWT signing key | Remote |
| [CVE-2026-58062](agent/exploits/cve_2026_58062.py) | assessment of CVE-2026-58062; no remote detector or target I/O | Offline inventory |
| [CVE-2026-58138](agent/exploits/cve_2026_58138.py) | Conductor CVE-2026-58138 script evaluation | Remote |
| [CVE-2026-58455](agent/exploits/cve_2026_58455.py) | Dockwatch <= 0.6.567 unauthenticated OS command injection via compose.php (CVE-2026-58455) | Remote |
| [CVE-2026-59309](agent/exploits/cve_2026_59309.py) | vCenter CVE-2026-59309 POTENTIAL EXPOSURE | Remote |
| [CVE-2026-59310](agent/exploits/cve_2026_59310.py) | vCenter CVE-2026-59310 POTENTIAL EXPOSURE | Remote |
| [CVE-2026-59650](agent/exploits/cve_2026_59650.py) | assessment of CVE-2026-59650; no remote detector or target I/O | Offline inventory |
| [CVE-2026-59726](agent/exploits/cve_2026_59726.py) | ruflo < 3.16.3 unauthenticated remote code execution via MCP bridge terminal_execute (CVE-2026-59726) | Remote |
| [CVE-2026-59774](agent/exploits/cve_2026_59774.py) | Gitea CVE-2026-59774 POTENTIAL EXPOSURE | Remote |
| [CVE-2026-59822](agent/exploits/cve_2026_59822.py) | LiteLLM CVE-2026-59822 | Remote |
| [CVE-2026-59826](agent/exploits/cve_2026_59826.py) | Metabase CVE-2026-59826 H2 database creation code execution | Remote |
| [CVE-2026-59827](agent/exploits/cve_2026_59827.py) | Metabase CVE-2026-59827 H2 query-result deserialization | Remote |
| [CVE-2026-60004](agent/exploits/cve_2026_60004.py) | Gitea CVE-2026-60004 POTENTIAL EXPOSURE | Remote |
| [CVE-2026-61560](agent/exploits/cve_2026_61560.py) | GitLab MCP Server unauthenticated SSE transport (CVE-2026-61560) | Remote |
| [CVE-2026-63030](agent/exploits/cve_2026_63030.py) | WordPress pre-auth batch route confusion (CVE-2026-63030) | Remote |
| [CVE-2026-63077](agent/exploits/cve_2026_63077.py) | JetBrains TeamCity CVE-2026-63077 | Remote |
| [CVE-2026-63189](agent/exploits/cve_2026_63189.py) | [Dialoqbase unauthenticated arbitrary file read through the view route](docs/dialoqbase-2026-63189.md) | Remote |
| [CVE-2026-64849](agent/exploits/cve_2026_64849.py) | MLflow CVE-2026-64849 webhook SSRF | Remote |
| [CVE-2026-65182](agent/exploits/cve_2026_65182.py) | Tomcat constraint ordering CVE-2026-65182 | Offline inventory |
| [CVE-2026-65555](agent/exploits/wordpress_readme_2026.py) | Uncanny Toolkit for LearnDash (CVE-2026-65555) | Remote |
| [CVE-2026-65637](agent/exploits/cve_2026_65637.py) | Tomcat HTTP/2 strict-SNI CVE-2026-65637 | Offline inventory |
| [CVE-2026-65761](agent/exploits/cve_2026_65761.py) | Joomla EasyStore 1.0.0-2.0.1 unauthenticated SQL injection via product search (CVE-2026-65761) | Remote |
| [CVE-2026-65905](agent/exploits/cve_2026_65905.py) | Tomcat DIGEST replay CVE-2026-65905 | Offline inventory |
| [CVE-2026-65906](agent/exploits/cve_2026_65906.py) | TeamCity CVE-2026-65906 (advertised release) | Remote |
| [CVE-2026-65907](agent/exploits/cve_2026_65907.py) | TeamCity CVE-2026-65907 (advertised release) | Remote |
| [CVE-2026-67276](agent/exploits/cve_2026_67276.py) | RouterOS SSH RSA CVE-2026-67276 | Offline inventory |
| [CVE-2026-68507](agent/exploits/cve_2026_68507.py) | ideon unauthenticated link-preview server-side request forgery (CVE-2026-68507) | Remote |
| [CVE-2026-68525](agent/exploits/cve_2026_68525.py) | Tomcat FORM constraints CVE-2026-68525 | Offline inventory |
| [CVE-2026-69084](agent/exploits/cve_2026_69084.py) | SiYuan CVE-2026-69084 publish-mode SQL execution | Remote |
| [CVE-2026-69085](agent/exploits/cve_2026_69085.py) | SiYuan CVE-2026-69085 searchDocs SQL injection | Remote |
| [CVE-2026-69158](agent/exploits/cve_2026_69158.py) | [Atomic Server unauthenticated full-response server-side request forgery (CVE-2026-69158)](docs/atomic-server-2026-69158.md) | Remote |
| [CVE-2026-69251](agent/exploits/cve_2026_69251.py) | Flowise CVE-2026-69251 TypeORM RCE | Remote |
| [CVE-2026-69697](agent/exploits/cve_2026_69697.py) | [Faveo Helpdesk unauthenticated checkUrl server-side request forgery (CVE-2026-69697)](docs/cve-2026-69697.md) | Remote |
| [CVE-2026-71495](agent/exploits/cve_2026_71495.py) | Wanderer unauthenticated server-side request forgery (CVE-2026-71495) | Remote |
| [CVE-2026-72898](agent/exploits/cve_2026_72898.py) | Metabase CVE-2026-72898 password-reset SQL injection | Remote |
| [CVE-2026-72899](agent/exploits/cve_2026_72899.py) | Metabase CVE-2026-72899 public-link field-filter SQL injection | Remote |
| [CVE-2026-72900](agent/exploits/cve_2026_72900.py) | Metabase CVE-2026-72900 audit database authorization bypass | Remote |
| [CVE-2026-73453](agent/exploits/cve_2026_73453.py) | Arista EOS P4Runtime CVE-2026-73453 | Offline inventory |
| [CVE-2026-73577](agent/exploits/cve_2026_73577.py) | Apache OFBiz CVE-2026-73577 unauthenticated path-suffix view authorization bypass | Remote |
| [CVE-2026-73969](agent/exploits/cve_2026_73969.py) | AnsibleForms public fallback JWT signing secret authentication bypass (CVE-2026-73969) | Remote |
| [CVE-2026-74849](agent/exploits/cve_2026_74849.py) | CVE-2026-74849 | Offline inventory |
| [CVE-2026-75595](agent/exploits/cve_2026_75595.py) | assessment of Netty SNI CVE-2026-75595, without target I/O | Offline inventory |
| [CVE-2026-76460](agent/exploits/cve_2026_76460.py) | Cisco ISE MNT API authentication bypass (CVE-2026-76460) | Remote |
| [CVE-2026-76461](agent/exploits/cve_2026_76461.py) | Cisco Secure Email Gateway CVE-2026-76461 | Offline inventory |
| [CVE-2026-76465](agent/exploits/cve_2026_76465.py) | MPLS OAM CVE-2026-76465 owner inventory; no packet probes | Offline inventory |
| [CVE-2026-76471](agent/exploits/cve_2026_76471.py) | NX-API CVE-2026-76471 owner inventory; no crafted HTTP requests | Offline inventory |
| [CVE-2026-76504](agent/exploits/cve_2026_76504.py) | Cisco Catalyst SD-WAN Manager URI-encoding authentication bypass (CVE-2026-76504) | Remote |
| [CVE-2026-76904](agent/exploits/cve_2026_76904.py) | GeoServer jsonArrayContains SQL injection (CVE-2026-76904) | Remote |
| [CVE-2026-77295](agent/exploits/cve_2026_77295.py) | MyMangaDB unauthenticated database export (CVE-2026-77295) | Remote |
| [CVE-2026-77338](agent/exploits/cve_2026_77338.py) | [Sprout Track public fallback JWT signing secret authentication bypass (CVE-2026-77338)](docs/sprout-track-2026-77338.md) | Remote |
| [CVE-2026-77367](agent/exploits/cve_2026_77367.py) | Daptin unauthenticated SQL injection via the entity-list sort parameter (CVE-2026-77367) | Remote |
| [CVE-2026-79844](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79845](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79846](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79847](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79848](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79849](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79850](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79851](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79852](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79853](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79854](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79855](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79856](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79857](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79858](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79859](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79860](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79861](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79862](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79863](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79864](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79865](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79866](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79867](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79868](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79869](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79870](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79871](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79872](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79873](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79874](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79875](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-79876](agent/exploits/hpe_2026_05162.py) | HPE AOS HPESBNW05162 | Remote |
| [CVE-2026-81578](agent/exploits/cve_2026_81578.py) | PaperCut NG/MF CVE-2026-81578 | Remote |
| [CVE-2026-82078](agent/exploits/cve_2026_82078.py) | PaperCut NG/MF CVE-2026-82078 | Remote |
| [CVE-2026-82329](agent/exploits/cve_2026_82329.py) | JFrog Artifactory blank join-key authentication bypass (CVE-2026-82329) | Remote |
| [CVE-2026-82489](agent/exploits/cve_2026_82489.py) | openIMIS ReportBro preview unauthenticated arbitrary file read | Remote |
| [CVE-2026-84411](agent/exploits/cve_2026_84411.py) | RouterOS web-management CVE-2026-84411 | Offline inventory |
| [CVE-2026-85595](agent/exploits/cve_2026_85595.py) | Traefik CVE-2026-85595 digestAuth bypass | Remote |
| [CVE-2026-85706](agent/exploits/cve_2026_85706.py) | GitLab unauthenticated arbitrary file read (CVE-2026-85706) | Remote |
| [CVE-2026-85714](agent/exploits/cve_2026_85714.py) | Stirling-PDF CVE-2026-85714 H2 import RCE | Remote |
| [CVE-2026-86005](agent/exploits/cve_2026_86005.py) | Chartbrew CVE-2026-86005 unauthenticated BullMQ dashboard | Remote |
| [CVE-2026-86206](agent/exploits/cve_2026_86206.py) | N-able N-central internal API access-control filter bypass via path confusion and Forwarded header spoofing (CVE-2026-86206) | Remote |
| [CVE-2026-86312](agent/exploits/cve_2026_86312.py) | [Apache Solr PingRequestHandler request-delegate authorization bypass (CVE-2026-86312)](docs/cve-2026-86312.md) | Remote |
| [CVE-2026-86426](agent/exploits/cve_2026_86426.py) | LibreNMS before 26.8.0 API authentication bypass via token type confusion (CVE-2026-86426) | Remote |
| [CVE-2026-87719](agent/exploits/cve_2026_87719.py) | GitLab Duo Chat CVE-2026-87719 | Offline inventory |
| [CVE-2026-87902](agent/exploits/cve_2026_87902.py) | WordPress page-template local file inclusion (CVE-2026-87902) | Remote |
| [CVE-2026-88771](agent/exploits/cve_2026_88771.py) | NetScaler CVE-2026-88771 | Remote |
| [CVE-2026-88772](agent/exploits/cve_2026_88772.py) | NetScaler CVE-2026-88772 | Remote |
| [CVE-2026-89026](agent/exploits/cve_2026_89026.py) | Issabel Framework PBX API hard-coded JWT key (CVE-2026-89026) | Remote |
| [CVE-2026-89078](agent/exploits/cve_2026_89078.py) | CVE-2026-89078 | Offline inventory |
| [CVE-2026-90436](agent/exploits/cve_2026_90436.py) | Apache Axis 1.x CVE-2026-90436 unauthenticated SOAP fault class-loading RCE | Remote |
| [CVE-2026-93479](agent/exploits/cve_2026_93479.py) | NGINX root/access-log CVE-2026-93479 | Offline inventory |
| [CVE-2026-93577](agent/exploits/cve_2026_93577.py) | CVE-2026-93577 | Offline inventory |
| [CVE-2026-93616](agent/exploits/cve_2026_93616.py) | Check Point Management Server unauthenticated directory traversal to RCE (CVE-2026-93616) | Remote |
| [CVE-2026-93674](agent/exploits/cve_2026_93674.py) | Langflow CVE-2026-93674 import-validation RCE | Remote |
| [CVE-2026-94169](agent/exploits/cve_2026_94169.py) | The Grid WordPress plugin <= 2.8.1 unauthenticated local file inclusion (CVE-2026-94169) | Remote |
| [CVE-2026-96652](agent/exploits/cve_2026_96652.py) | Plex Media Server CVE-2026-96652/96654/96655/96656 chain | Remote |
| [CVE-2026-96654](agent/exploits/cve_2026_96652.py) | Plex Media Server CVE-2026-96652/96654/96655/96656 chain | Remote |
| [CVE-2026-96655](agent/exploits/cve_2026_96652.py) | Plex Media Server CVE-2026-96652/96654/96655/96656 chain | Remote |
| [CVE-2026-96656](agent/exploits/cve_2026_96652.py) | Plex Media Server CVE-2026-96652/96654/96655/96656 chain | Remote |
| [CVE-2026-97229](agent/exploits/cve_2026_97229.py) | CVE-2026-97229 | Offline inventory |
| [CVE-2026-100109](agent/exploits/wordpress_readme_2026.py) | Security For WooCommerce (CVE-2026-100109) | Remote |
| [CVE-2026-102084](agent/exploits/cve_2026_102084.py) | Junos ADVPN CVE-2026-102084 | Offline inventory |
| [CVE-2026-102610](agent/exploits/cve_2026_102610.py) | fast-agent MCP server unauthenticated remote agent access (CVE-2026-102610) | Remote |
| [CVE-2026-102782](agent/exploits/cve_2026_102782.py) | OrdaSoft Simple Membership < 7.4.0 unauthenticated SQL injection via checkLoginPass (CVE-2026-102782) | Remote |
| [CVE-2026-102894](agent/exploits/cve_2026_102894.py) | GPUStack CVE-2026-102894 unauthenticated SAML callback account takeover | Remote |
| [CVE-2026-102895](agent/exploits/cve_2026_102895.py) | GPUStack CVE-2026-102895 unauthenticated administrator bypass | Remote |
| [CVE-2026-103956](agent/exploits/cve_2026_103956.py) | Loom CVE-2026-103956 authentication bypass | Remote |
| [CVE-2026-104203](agent/exploits/cve_2026_104203.py) | Traccar CVE-2026-104203 media authentication bypass via semicolon path parameter | Remote |
| [CVE-2026-104608](agent/exploits/cve_2026_104608.py) | GitHub Enterprise Server CVE-2026-104608 (babeld use-after-free RCE) and CVE-2026-110288 (ChatOps CSRF); exploitability unconfirmed | Remote |
| [CVE-2026-104935](agent/exploits/cve_2026_104935.py) | Ivanti Connect Secure CVE-2026-104935 | Remote |
| [CVE-2026-104998](agent/exploits/cve_2026_104998.py) | [Product Input Fields for WooCommerce <= 2.1.0 unauthenticated file upload (advertised-release exposure)](docs/cve-2026-104998.md) | Remote |
| [CVE-2026-105133](agent/exploits/cve_2026_105133.py) | AhsayCBS ListSystemUsers.do authentication bypass (CVE-2026-105133) | Remote |
| [CVE-2026-105740](agent/exploits/cve_2026_105740.py) | Langflow CVE-2026-105740 authenticated MCP RCE | Remote |
| [CVE-2026-106125](agent/exploits/cve_2026_106125.py) | [Sneeit Framework <= 8.7 unauthenticated remote code execution via call_user_func (CVE-2026-106125)](docs/cve-2026-106125.md) | Remote |
| [CVE-2026-107406](agent/exploits/cve_2026_107406.py) | assessment of NetScaler SAML potential exposure | Offline inventory |
| [CVE-2026-107654](agent/exploits/cve_2026_107654.py) | [WPGuppy advertised-release exposure (CVE-2026-107654)](docs/cve-2026-107654.md) | Remote |
| [CVE-2026-107656](agent/exploits/cve_2026_107656.py) | FortiSandbox GUI exposure assessment with edition-specific bounds | Offline inventory |
| [CVE-2026-107861](agent/exploits/kiloview_2026_10.py) | Kiloview E3 October 2026 critical command injection | Remote |
| [CVE-2026-109122](agent/exploits/kiloview_2026_10.py) | Kiloview E3 October 2026 critical command injection | Remote |
| [CVE-2026-109586](agent/exploits/wp_staging_rest_gate_bypass.py) | [WP STAGING staging-site login gate bypass via empty rest_route](docs/cve-2026-109586.md) | Remote |
| [CVE-2026-109618](agent/exploits/cve_2026_109618.py) | PHP Core CVE-2026-109618 Session Upload Progress Use-After-Free | Remote + inventory |
| [CVE-2026-109619](agent/exploits/cve_2026_109619.py) | PHP Core CVE-2026-109619 SAPI Multipart Request Handling | Remote + inventory |
| [CVE-2026-110003](agent/exploits/cve_2026_110003.py) | Payara Server remote administration access-restriction bypass (CVE-2026-110003) | Remote |
| [CVE-2026-110243](agent/exploits/kiloview_2026_10.py) | Kiloview E3 October 2026 critical command injection | Remote |
| [CVE-2026-110264](agent/exploits/cve_2026_110264.py) | CVE-2026-110264 | Offline inventory |
| [CVE-2026-110288](agent/exploits/cve_2026_104608.py) | GitHub Enterprise Server CVE-2026-104608 (babeld use-after-free RCE) and CVE-2026-110288 (ChatOps CSRF); exploitability unconfirmed | Remote |
| [CVE-2026-110372](agent/exploits/cve_2026_110372.py) | OttoKit (SureTriggers) <= 1.1.40 unauthenticated privilege escalation via the connection-denied token (CVE-2026-110372) | Remote |
| [CVE-2026-110447](agent/exploits/cve_2026_110447.py) | Collabora built-in CODE CVE-2026-110447 | Remote |
| [CVE-2026-111057](agent/exploits/cve_2026_111057.py) | Mercury 3.0.0-3.2.3 unauthenticated Jupyter terminal API access (CVE-2026-111057) | Remote |
| [CVE-2026-111497](agent/exploits/cve_2026_111497.py) | Node.js Brotli Decoder Out-of-Bounds Write (Node2Shell) | Remote + inventory |
| [CVE-2026-114432](agent/exploits/cve_2026_114432.py) | [Contact Form 7 unauthenticated arbitrary file upload (advertised-release exposure)](docs/cve-2026-114432.md) | Remote |
| [CVE-2026-114509](agent/exploits/cve_2026_114509.py) | Laravel TokenGuard authentication bypass (CVE-2026-114509) | Remote |
| [CVE-2026-114516](agent/exploits/cve_2026_114516.py) | [Etherpad pre-authentication static-asset path traversal](docs/etherpad-2026-114516.md) | Remote |
| [CVE-2026-114612](agent/exploits/cve_2026_114612.py) | LiteLLM CVE-2026-114612 | Remote |
| [CVE-2026-114625](agent/exploits/cve_2026_114625.py) | CVE-2026-114625 | Offline inventory |
| [CVE-2026-114938](agent/exploits/cve_2026_114938.py) | Java4Shell affected JVM metadata and trusted inventory (potential exposure) | Remote + inventory |
| [CVE-2026-115547](agent/exploits/cve_2026_115547.py) | Okta Access Gateway CVE-2026-115547 | Remote |
| [CVE-2026-115560](agent/exploits/cve_2026_115560.py) | PHP Core CVE-2026-115560 Session Upload Progress Serializer RCE | Remote + inventory |
| [CVE-2026-115867](agent/exploits/cve_2026_115867.py) | Contact Form Entries arbitrary file upload (advertised-release exposure) (CVE-2026-115867) | Remote |
| [CVE-2026-116485](agent/exploits/cve_2026_116485.py) | danmu_api default admin-token exposure (CVE-2026-116485) | Remote |
| [CVE-2026-116747](agent/exploits/cve_2026_116747.py) | Kener 3.0.0 - 4.1.9 authentication bypass via hardcoded fallback JWT secret (CVE-2026-116747) | Remote |
| [CVE-2026-118066](agent/exploits/cve_2026_118066.py) | LatePoint <= 5.7.6 unauthenticated authentication bypass via order_intent_key SQL operator injection (CVE-2026-118066) | Remote |
| [CVE-2026-118623](agent/exploits/cve_2026_118623.py) | MLflow CVE-2026-118623 pickle evaluation artifact deserialization RCE | Remote |
| [CVE-2026-118627](agent/exploits/cve_2026_118627.py) | MLflow CVE-2026-118627 SHAP explainer deserialization RCE | Remote |
| [CVE-2026-118628](agent/exploits/cve_2026_118628.py) | MLflow CVE-2026-118628 get-artifacts SSRF information disclosure | Remote |
| [CVE-2026-119481](agent/exploits/wordpress_readme_2026.py) | JetFormBuilder (CVE-2026-119481) | Remote |
| [CVE-2026-119923](agent/exploits/cve_2026_119923.py) | Babelfish for PostgreSQL TDS endpoint (CVE-2026-119923 / CVE-2026-119924; running release not observable) | Remote |
| [CVE-2026-119924](agent/exploits/cve_2026_119923.py) | Babelfish for PostgreSQL TDS endpoint (CVE-2026-119923 / CVE-2026-119924; running release not observable) | Remote |
| [CVE-2026-119977](agent/exploits/cve_2026_119977.py) | WordPress Core CVE-2026-119977 upgrade-window remote code execution | Remote |
| [CVE-2026-120201](agent/exploits/cve_2026_120201.py) | Jpom 2.10.0-2.11.12 unauthenticated auth bypass via JPOM-USER-TOKEN header (CVE-2026-120201) | Remote |
| [CVE-2026-120442](agent/exploits/cve_2026_120442.py) | ape-volo-admin hardcoded JWT key authentication bypass (CVE-2026-120442) | Remote |
| [CVE-2026-120656](agent/exploits/cve_2026_120656.py) | OpenKruise unauthenticated pprof debug endpoint exposed (CVE-2026-120656) | Remote |
| [CVE-2026-120701](agent/exploits/cve_2026_120701.py) | [GeoServer WPS DownloadMap unauthenticated SSRF](docs/cve-2026-120701.md) | Remote |
| [CVE-2026-120705](agent/exploits/cve_2026_120705.py) | [GeoServer WFS GetFeatureById XML injection and local file read](docs/cve-2026-120705.md) | Remote |
| [CVE-2026-120706](agent/exploits/cve_2026_120706.py) | [GeoServer WPS inline VRT / GDAL SSRF and local file read](docs/cve-2026-120706.md) | Remote |
| [CVE-2026-123007](agent/exploits/cve_2026_123007.py) | Nginx2Shell nginx HTTP/2 remote code execution exposure (CVE-2026-123007 / CVE-2026-123633) | Remote |
| [CVE-2026-123158](agent/exploits/cve_2026_123158.py) | OpenSSH Password Authentication Bypass on musl libc (CVE-2026-123158, 'sshole') | Remote |
| [CVE-2026-123201](agent/exploits/cve_2026_123201.py) | bukuserver unauthenticated server-side request forgery (CVE-2026-123201) | Remote |
| [CVE-2026-123214](agent/exploits/cve_2026_123214.py) | [Joomla web installer remains usable on an installed site](docs/cve-2026-123214.md) | Remote |
| [CVE-2026-123270](agent/exploits/cve_2026_123270.py) | Redpanda Connect unauthenticated streams management API (CVE-2026-123270) | Remote |
| [CVE-2026-123488](agent/exploits/cve_2026_123488.py) | Craft CMS search SQL injection (CVE-2026-123488) | Remote |
| [CVE-2026-123633](agent/exploits/cve_2026_123007.py) | Nginx2Shell nginx HTTP/2 remote code execution exposure (CVE-2026-123007 / CVE-2026-123633) | Remote |
| [CVE-2026-123807](agent/exploits/cve_2026_123807.py) | Signal K Server unauthenticated resources path traversal (CVE-2026-123807) | Remote |
| [CVE-2026-123903](agent/exploits/cve_2026_123903.py) | VMware vCenter Directory Service authentication bypass potential exposure (CVE-2026-123903) | Remote |
| [CVE-2026-123910](agent/exploits/cve_2026_123910.py) | [VMware ESXi I/O filter service CVE-2026-123910/123911 POTENTIAL EXPOSURE](docs/cve-2026-123910.md) | Remote |
| [CVE-2026-123911](agent/exploits/cve_2026_123910.py) | [VMware ESXi I/O filter service CVE-2026-123910/123911 POTENTIAL EXPOSURE](docs/cve-2026-123910.md) | Remote |
| [CVE-2026-124002](agent/exploits/cve_2026_124002.py) | Copeland/Dixell XWEB EVO pre-authentication OS command injection (CVE-2026-124002) | Remote |
| [CVE-2026-125331](agent/exploits/cve_2026_125331.py) | HarnessRouter console internal-key relay authorization bypass (CVE-2026-125331) | Remote |
| [CVE-2026-125370](agent/exploits/cve_2026_125370.py) | Kubero public fallback JWT secret authentication bypass (CVE-2026-125370) | Remote |
| [CVE-2026-126755](agent/exploits/cve_2026_126755.py) | ArangoDB URL-encoded-underscore authentication bypass (CVE-2026-126755) | Remote |
| [CVE-2026-126984](agent/exploits/cve_2026_126984.py) | [Pulp Python pull-through redirect server-side request forgery](docs/cve-2026-126984.md) | Remote |
| [CVE-2026-126997](agent/exploits/cve_2026_126997.py) | JeecgBoot airag flow-run unauthenticated SSRF dispatch (CVE-2026-126997) | Remote |
| [CVE-2026-126998](agent/exploits/cve_2026_126998.py) | JeecgBoot OpenAPI OPTIONS authentication bypass and admin-data self-proxy (CVE-2026-126998) | Remote |
| [CVE-2026-127024](agent/exploits/cve_2026_127024.py) | WordForm unauthenticated arbitrary file upload leading to remote code execution | Remote |
| [CVE-2026-127046](agent/exploits/cve_2026_127046.py) | MISP Modules unauthenticated external-tools API-key disclosure (CVE-2026-127046) | Remote |
| [CVE-2026-127279](agent/exploits/cve_2026_127279.py) | ACPs-community discovery-server unauthenticated management API (CVE-2026-127279) | Remote |
| [CVE-2026-127286](agent/exploits/cve_2026_127286.py) | Meetily self-hosted backend exposes its unauthenticated API (CVE-2026-127286) | Remote |
| [CVE-2026-129171](agent/exploits/cve_2026_129171.py) | NginxPulse unauthenticated SQL injection via /api/stats/:type (CVE-2026-129171) | Remote |
| [CVE-2026-129243](agent/exploits/cve_2026_129243.py) | [GeoServer prefixed-service authorization bypass](docs/cve-2026-129243.md) | Remote |
| [CVE-2026-129448](agent/exploits/cve_2026_129448.py) | [Apache Roller unauthenticated XML-RPC extension-type deserialization (CVE-2026-129448 / CVE-2026-82384)](docs/cve-2026-129448.md) | Remote |
| [CVE-2026-129485](agent/exploits/cve_2026_129485.py) | Kroki BlockDiag unauthenticated server-side request forgery (CVE-2026-129485) | Remote |
| [CVE-2026-129493](agent/exploits/cve_2026_129493.py) | Bolo (bolo-solo) unauthenticated article view-password disclosure (CVE-2026-129493) | Remote |
| [CVE-2026-129514](agent/exploits/cve_2026_129514.py) | [hexpm unauthenticated Erlang term parser accepts struct maps (CVE-2026-129514 RCE precondition)](docs/cve-2026-129514.md) | Remote |
| [CVE-2026-129877](agent/exploits/cve_2026_129877.py) | DeepAudit unauthenticated configuration endpoint discloses server secrets (CVE-2026-129877) | Remote |
| [CVE-2026-129968](agent/exploits/cve_2026_129968.py) | [LiteSpeed Cache for PrestaShop unauthenticated Smarty template evaluation](docs/cve-2026-129968.md) | Remote |
| [CVE-2026-130081](agent/exploits/cve_2026_130081.py) | B3log Solo unauthenticated article view-password disclosure (CVE-2026-130081) | Remote |
| [CVE-2026-130591](agent/exploits/cve_2026_130591.py) | [53AIHub unauthenticated file preview and file-version content access](docs/cve-2026-130591.md) | Remote |
| [CVE-2026-130841](agent/exploits/cve_2026_130841.py) | [ioBroker.lovelace unauthenticated static-route path traversal](docs/iobroker-lovelace-2026-130841.md) | Remote |
| [CVE-2026-130860](agent/exploits/cve_2026_130860.py) | Flagr default basic-auth whitelist exposes the flag-management write API (CVE-2026-130860) | Remote |
| [CVE-2026-130867](agent/exploits/cve_2026_130867.py) | [GreaterWMS static route serves files outside the public asset directory to unauthenticated requesters](docs/greaterwms-2026-130867.md) | Remote + inventory |
| [CVE-2026-131971](agent/exploits/cve_2026_131971.py) | [GetPaid unauthenticated invoice disclosure through the payment-form embed endpoint](docs/getpaid-2026-131971.md) | Remote |
| [CVE-2026-132736](agent/exploits/cve_2026_132736.py) | [MediaWiki REST Content-Type expanded as wikitext before the read check](docs/cve-2026-132736.md) | Remote |
| [CVE-2026-133335](agent/exploits/cve_2026_133335.py) | [VirtueMart unauthenticated controller-fallback local file inclusion](docs/cve-2026-133335.md) | Remote |
| [CVE-2026-133464](agent/exploits/cve_2026_133464.py) | [SeaweedFS SFTP empty-password authentication bypass](docs/cve-2026-133464.md) | Remote |
| [CVE-2026-133469](agent/exploits/cve_2026_133469.py) | [Xen Orchestra REST API authentication bypass with an empty-object token cookie](docs/cve-2026-133469.md) | Remote |
| [CVE-2026-134167](agent/exploits/cve_2026_134167.py) | [devpi-web unauthenticated documentation path traversal](docs/devpi-2026-134167.md) | Remote |
| [CVE-2026-134249](agent/exploits/cve_2026_134249.py) | [SiYuan authentication bypass via trusted loopback-proxy forwarded headers](docs/siyuan-2026-134249.md) | Remote |
| [CVE-2026-134748](agent/exploits/cve_2026_134748.py) | [Members Private Site login-path authorization bypass](docs/members-2026-134748.md) | Remote |
| [CVE-2026-134796](agent/exploits/cve_2026_134796.py) | [Donetick unauthenticated asset signature bypass and path traversal](docs/cve-2026-134796.md) | Remote |
| [CVE-2026-134825](agent/exploits/cve_2026_134825.py) | [Gradio run-history authentication bypass via a forged Host header](docs/gradio-2026-134825.md) | Remote |
| [CVE-2026-135009](agent/exploits/cve_2026_135009.py) | [Media Library Assistant SQL injection (advertised-release exposure)](docs/cve-2026-135009.md) | Remote |
| [CVE-2026-135024](agent/exploits/cve_2026_135024.py) | [WP Job Portal unauthenticated saved-job shortlist access](docs/cve-2026-135024.md) | Remote |
| [CVE-2026-135161](agent/exploits/cve_2026_135161.py) | [Interstellar Wisp proxy permits unauthenticated loopback and internal connections](docs/cve-2026-135161.md) | Remote |
| [CVE-2026-135208](agent/exploits/cve_2026_135208.py) | [Kerberos Agent hard-coded JWT fallback key authentication bypass](docs/cve-2026-135208.md) | Remote |
| [CVE-2026-135266](agent/exploits/cve_2026_135266.py) | [Music Player for WooCommerce unauthenticated arbitrary file read (advertised-release exposure)](docs/cve-2026-135266.md) | Remote |
| [CVE-2026-135479](agent/exploits/cve_2026_135479.py) | [Merchant for WooCommerce unauthenticated Quick View disclosure of non-public products](docs/cve-2026-135479.md) | Remote |
| [CVE-2026-135641](agent/exploits/cve_2026_135641.py) | [WP Job Portal unauthenticated socialid-cookie authentication bypass](docs/cve-2026-135641.md) | Remote |
| [CVE-2026-135688](agent/exploits/cve_2026_135688.py) | [Idno webmention source SSRF](docs/cve-2026-135688.md) | Remote |
| [CVE-2026-135697](agent/exploits/cve_2026_135697.py) | [CleverReach WP unauthenticated non-public post disclosure](docs/cve-2026-135697.md) | Remote |
| [CVE-2026-136113](agent/exploits/cve_2026_136113.py) | [Hello Clever Gateway for WooCommerce unauthenticated SQL injection](docs/cve-2026-136113.md) | Remote |
| [CVE-2026-136132](agent/exploits/cve_2026_136132.py) | [Pangolin path-based access-rule bypass through encoded slashes](docs/cve-2026-136132.md) | Remote |
| [CVE-2026-136177](agent/exploits/cve_2026_136177.py) | [Gitea Mirror unauthenticated connection-test server-side request forgery](docs/cve-2026-136177.md) | Remote |
| [CVE-2026-136181](agent/exploits/cve_2026_136181.py) | [cnpmcore unauthenticated upstream registry authToken disclosure](docs/cve-2026-136181.md) | Remote |
| [CVE-2026-136488](agent/exploits/cve_2026_136488.py) | [GeoDirectory unauthenticated SQL injection (advertised-release exposure)](docs/cve-2026-136488.md) | Remote |
| [CVE-2026-137189](agent/exploits/cve_2026_137189.py) | [Jupyter MCP Server management-route Host-header authorization bypass](docs/cve-2026-137189.md) | Remote |
| [CVE-2026-137497](agent/exploits/cve_2026_137497.py) | [Budibase public settings endpoint discloses LiteLLM credentials](docs/cve-2026-137497.md) | Remote |
| [CVE-2026-137826](agent/exploits/cve_2026_137826.py) | [Lookyloo unauthenticated remote-capture pull server-side request forgery](docs/cve-2026-137826.md) | Remote |
| [CVE-2026-137953](agent/exploits/cve_2026_137953.py) | [DeepResearch agent API accessible without authentication](docs/cve-2026-137953.md) | Remote |
| [CVE-2026-137955](agent/exploits/cve_2026_137955.py) | [PlantUML Server unauthenticated local file access through @startdot](docs/cve-2026-137955.md) | Remote |
| [CVE-2026-138026](agent/exploits/cve_2026_138026.py) | [Crypto APIs MCP servers unauthenticated Streamable HTTP transport](docs/cve-2026-138026.md) | Remote |
| [CVE-2026-138034](agent/exploits/cve_2026_138034.py) | [BigCommerce API MCP server unauthenticated SSE transport](docs/cve-2026-138034.md) | Remote |
| [CVE-2026-138078](agent/exploits/cve_2026_138078.py) | [Fusion RSS reader predictable Fever API key in OIDC-only deployments](docs/cve-2026-138078.md) | Remote |
| [CVE-2026-138113](agent/exploits/cve_2026_138113.py) | [Synaplan legacy API unauthenticated account actions](docs/cve-2026-138113.md) | Remote |
| [CVE-2026-138294](agent/exploits/cve_2026_138294.py) | [GPAC httpout unauthenticated path traversal and file read](docs/cve-2026-138294.md) | Remote |
| [CVE-2026-138331](agent/exploits/cve_2026_138331.py) | [Gopeed unauthenticated web proxy server-side request forgery](docs/cve-2026-138331.md) | Remote |
| [CVE-2026-139893](agent/exploits/cve_2026_139893.py) | [blocky unauthenticated pprof debug endpoints](docs/cve-2026-139893.md) | Remote |
