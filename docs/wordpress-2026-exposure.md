# WordPress plugin potential exposure checks added in the 2026 gap batch

These checks report **POTENTIAL ADVERTISED-RELEASE EXPOSURE** for WordPress plugins: the reader fetches the plugin's exact public readme only after same-origin WordPress REST index corroboration and a 404 negative control, and never calls a plugin endpoint, submits a form or sends an SQL payload. The batch now covers **32 remote CVE checks across 29 plugin slugs** plus **one owner-inventory-only Avada Builder assessment** (30 slugs, 33 CVEs total), verified 2026-11-05 through 2026-12-20.

The CVE year is not the batch year: the first 19 remote templates appeared on Nuclei main during 2026, while the 2026-11-06 extension (CVE-2026-119481, CVE-2026-65555 and CVE-2026-100109) was selected from the 2026-11-04T01:20Z–2026-11-06T01:20Z NVD window and the Patchstack, CVEProject and WPScan CNA records.

Recent extensions from the Wordfence and Patchstack CNAs:

- 2026-12-02: CVE-2026-126756 (Listdom).
- 2026-12-10: CVE-2026-130636 (Infocob CRM Forms).
- 2026-12-15: CVE-2026-142461 (Sunshine Photo Cart).
- 2026-12-16: CVE-2026-145201 (VikAppointments Services Booking Calendar) and CVE-2026-135648 (User Frontend).
- 2026-12-17: CVE-2026-146736 (KiviCare Clinic & Patient Management System).
- 2026-12-20 (Patchstack CNA, NVD window 2026-12-18T08:04Z–2026-12-20T08:04Z): CVE-2026-150885 (Advanced Custom Fields: Extended), CVE-2026-150907 (WP Travel Engine), CVE-2026-150940 (Relevanssi Live Ajax Search) and CVE-2026-150953 (VikBooking Hotel Booking Engine & PMS).

Nuclei established candidate scope only for the first batch; the primary advisory and vendor readmes establish every policy.

## Independent per-CVE registrations

The catalog and counts below describe the original batch. New detectors may use
an independent `agent/exploits/cve_*.py` module with a matching `docs/cve-*.md`
source note; those notes record each CVE's primary sources, range and metadata
provenance. They are intentionally separate from the legacy `PROFILES` table.

Independent modules construct the public `wordpress_readme_2026.Profile` type
and call `register_profile`. A CVE must be registered once; the helper rejects a
repeated stable key before replacement. The `_Profile` alias remains available
for existing registration modules. Per-CVE tests verify registry identity and
`custom_cve_list` selection.

## Evidence and result semantics

Remote findings prominently say **POTENTIAL ADVERTISED-RELEASE EXPOSURE**.
An exposed readme's `Stable tag` is distribution metadata. The installed plugin's
main PHP `Version` is authoritative for the installed version, and the readme
can be stale, copied, or inconsistent with deployed code. Remote checks leave
activation, privileges, prerequisite configuration, backports and exploitability
unknown. A matching tag establishes only an advertised affected release. An
empty result never establishes that a site is unaffected or patched.

The shared reader makes anonymous GET requests through the existing defensive
transport, without inherited credentials or cookies, redirects, or response
caching. At most two REST-index candidates are tried: the target's literal base
path first, then the origin root. Each must corroborate `wp/v2`, its routes map,
the root route's self URL, and the same-origin `home` base. The index's `url`
(`siteurl`) then determines the same-origin WordPress core/plugin base. This
supports a root REST index with core installed in `/wordpress` and a REST index
under `/blog`. Host/scheme/port mismatches, URL credentials, query strings,
encoded or dot path segments and inconsistent bases are rejected.

After that independent WordPress evidence, the reader fetches only the profile's
exact static readme path — wordpress.org's `readme.txt`, or `README.txt` for
WPBookit and WP Travel Engine — with the filename set per profile. It requires an exact observed plugin heading, allowing an initial
UTF-8 BOM and surrounding ASCII whitespace, and exactly one canonical `Stable
tag` in the initial block of recognized metadata fields. Markdown/WordPress
headings, free-form prose and unknown fields end that block; later tags cannot
supply the version. Duplicate tags, duplicate explicit `Version` headers,
conflicting explicit versions, malformed text, HTML documents and fork/build
suffixes are inconclusive. Inline Markdown/HTML examples in genuine readmes are
not HTML-document evidence. One to four canonical numeric components are retained
in reported evidence and compared after zero-padding; the fourth component is
never dropped. Requires/Tested/changelog values never supply the release.

A random nonexistent `.txt` path in the same plugin directory must return
404 or 410. Catch-all/soft-404 200 responses, redirects, errors and unavailable
controls are inconclusive. The REST index is bounded to 2 MiB and the readme to
256 KiB, both with five-second request timeouts; a response that exceeds its
bound is rejected, not parsed, so an oversized index yields no WordPress
attribution and the check returns inconclusive. The index cap is 2 MiB because a
live WooCommerce `/wp-json/` index measures about 1.3 MiB, so the 256 KiB default
rejected a plugin-heavy store of this size and silently reported no WordPress
attribution. Negative control bodies are never consumed. A normal successful
check uses three requests, or four when the first REST candidate does not
match.
No plugin AJAX actions, private REST records, logins, forms, OAST, state changes,
or exploitation payloads are used.

REST-hidden sites, custom content directories, nonstandard REST prefixes,
query-form REST routing, cross-origin mappings and unknown heading variants
remain inconclusive. Authoritative owner inventory is preferred.

Primary WordPress behavior sources:

- [How the readme works](https://developer.wordpress.org/plugins/wordpress-org/how-your-readme-txt-works/)
- [REST index fields, including siteurl and home](https://developer.wordpress.org/reference/classes/wp_rest_server/get_index/)
- [REST route self links](https://developer.wordpress.org/reference/classes/wp_rest_server/get_data_for_route/)
- [REST URLs use the home base](https://developer.wordpress.org/reference/functions/get_rest_url/)

## Per-CVE source table

`<=` includes its upper boundary; `<` excludes it. An absent lower bound means
the source identifies all releases through/before the upper bound, not a guessed
introduction version. Risk is the advisory CVSS severity, not confidence in
remote exploitation. Each remote profile has its own CVE metadata and registry
key, so `custom_cve_list` selects exactly one CVE even for shared plugin slugs.

| CVE | Plugin slug | Affected release interval | Severity | Assessment | Range authority | First on Nuclei main (UTC) |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2024-5333 | `the-events-calendar` | `< 6.8.2.1` | Medium | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/5xxx/CVE-2024-5333.json) | [2026-01-29T06:14:45+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2024/CVE-2024-5333.yaml) |
| CVE-2023-3452 | `canto` | `<= 3.0.4` | Critical | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2023/3xxx/CVE-2023-3452.json) | [2026-02-25T07:27:14+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2023/CVE-2023-3452.yaml) |
| CVE-2025-12536 | `sureforms` | `<= 1.13.1` | Medium | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/12xxx/CVE-2025-12536.json) | [2026-04-07T04:57:10+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2025/CVE-2025-12536.yaml) |
| CVE-2026-2416 | `geo-mashup` | `<= 1.13.17` | High | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/2xxx/CVE-2026-2416.json) | [2026-04-13T16:16:26+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-2416.yaml) |
| CVE-2025-69411 | `ioncube-tester-plus` | `<= 1.3` | High | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/69xxx/CVE-2025-69411.json) | [2026-04-19T08:11:36+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2025/CVE-2025-69411.yaml) |
| CVE-2025-13801 | `yoco-payment-gateway` | `<= 3.9.0` | High | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/13xxx/CVE-2025-13801.json) | [2026-04-23T08:24:23+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2025/CVE-2025-13801.yaml) |
| CVE-2025-9209 | `restropress` | `>= 3.0.0 and <= 3.2.1` | Critical | Advertised readme release | [Primary record](https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/restropress/restropress-online-food-ordering-system-300-3192-unauthenticated-information-exposure-to-authentication-bypass-via-forged-jwt) | [2026-04-23T10:39:42+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2025/CVE-2025-9209.yaml) |
| CVE-2025-12841 | `bookit` | `< 2.5.1` | Medium | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/12xxx/CVE-2025-12841.json) | [2026-05-20T06:58:20+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2025/CVE-2025-12841.yaml) |
| CVE-2026-8181 | `burst-statistics` | `>= 3.4.0 and <= 3.4.1.1` | Critical | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/8xxx/CVE-2026-8181.json) | [2026-05-27T06:26:59+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-8181.yaml) |
| CVE-2025-13773 | `woocommerce-delivery-notes` | `<= 5.8.0` | Critical | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2025/13xxx/CVE-2025-13773.json) | [2026-06-02T17:21:36+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2025/CVE-2025-13773.yaml) |
| CVE-2026-9290 | `wp-user-manager` | `<= 2.9.17` | High | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/9xxx/CVE-2026-9290.json) | [2026-06-11T00:09:01+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-9290.yaml) |
| CVE-2026-1980 | `wpbookit` | `<= 1.0.8` | Medium | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/1xxx/CVE-2026-1980.json) | [2026-07-21T05:34:06+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-1980.yaml) |
| CVE-2026-8713 | `fusion-builder` | `<= 3.15.3` | Critical | Owner inventory | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/8xxx/CVE-2026-8713.json) | [2026-07-27T13:06:41+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-8713.yaml) |
| CVE-2026-39468 | `meta-box` | `<= 5.11.1` | Medium | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/39xxx/CVE-2026-39468.json) | [2026-07-29T05:31:59+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-39468.yaml) |
| CVE-2019-14793 | `meta-box` | `< 4.16.3` | Medium | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2019/14xxx/CVE-2019-14793.json) | [2026-08-03T00:22:53+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2019/CVE-2019-14793.yaml) |
| CVE-2026-4060 | `geo-mashup` | `<= 1.13.18` | High | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/4xxx/CVE-2026-4060.json) | [2026-08-18T06:33:04+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-4060.yaml) |
| CVE-2026-49772 | `the-events-calendar` | `>= 6.15.12 and <= 6.16.2` | Critical | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/49xxx/CVE-2026-49772.json) | [2026-10-20T09:53:09+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-49772.yaml) |
| CVE-2026-52715 | `geo-my-wp` | `<= 4.5.5` | Critical | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/52xxx/CVE-2026-52715.json) | [2026-10-21T02:07:42+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-52715.yaml) |
| CVE-2026-9848 | `wp-ticket` | `<= 6.0.4` | High | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/9xxx/CVE-2026-9848.json) | [2026-10-26T08:41:27+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-9848.yaml) |
| CVE-2026-3296 | `everest-forms` | `<= 3.4.3` | Critical | Advertised readme release | [Primary record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/3xxx/CVE-2026-3296.json) | [2026-07-21T15:19:52+00:00](https://github.com/projectdiscovery/nuclei-templates/blob/fef763cd6e1da264eca8668741edef52faa743f6/http/cves/2026/CVE-2026-3296.yaml) |
| CVE-2026-119481 | `jetformbuilder` | `<= 3.6.7.1` | Critical | Advertised readme release | [Patchstack CNA](https://patchstack.com/database/wordpress/plugin/jetformbuilder/vulnerability/wordpress-jetformbuilder-plugin-3-6-7-1-privilege-escalation-vulnerability?_s_id=cve) | — (NVD/advisory discovery) |
| CVE-2026-65555 | `uncanny-learndash-toolkit` | `<= 3.8.2` | Critical | Advertised readme release | [CVEProject CNA record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/65xxx/CVE-2026-65555.json) | — (NVD/advisory discovery) |
| CVE-2026-100109 | `ultimate-security-for-woocommerce` | `>= 1.0.10 and <= 1.0.16` | Critical | Advertised readme release | [WPScan CNA](https://wpscan.com/vulnerability/b4d26eb3-ab32-456e-9f69-9ab300fdf44c/) | — (NVD/advisory discovery) |
| CVE-2026-126756 | `listdom` | `<= 6.4.0` | Critical | Advertised readme release | [Wordfence CNA](https://www.cve.org/CVERecord?id=CVE-2026-126756) | — (NVD/advisory discovery) |
| CVE-2026-130636 | `infocob-crm-forms` | `<= 2.7.0` | Critical | Advertised readme release | [Wordfence CNA](https://www.cve.org/CVERecord?id=CVE-2026-130636) | — (NVD/advisory discovery) |
| CVE-2026-142461 | `sunshine-photo-cart` | `<= 3.8.3` | High | Advertised readme release | [Wordfence CNA](https://www.wordfence.com/threat-intel/vulnerabilities/id/f0d3915f-56ab-441f-9283-86ca6304f9a7?source=cve) | — (NVD/advisory discovery) |
| CVE-2026-145201 | `vikappointments` | `<= 1.2.24` | Critical | Advertised readme release | [Wordfence CNA](https://www.wordfence.com/threat-intel/vulnerabilities/id/cfa2b236-c0aa-4c6d-ab47-887262e28adb?source=cve) | — (NVD/advisory discovery) |
| CVE-2026-135648 | `wp-user-frontend` | `<= 4.3.15` | Critical | Advertised readme release | [Wordfence CNA](https://www.wordfence.com/threat-intel/vulnerabilities/id/e0fd46fc-db45-4f45-8651-6215a28b25d7?source=cve) | — (NVD/advisory discovery) |
| CVE-2026-146736 | `kivicare-clinic-management-system` | `<= 4.5.6` | High | Advertised readme release | [Wordfence CNA](https://www.wordfence.com/threat-intel/vulnerabilities/id/b96e726b-8b69-49df-9892-f8d3582fb668?source=cve) | — (NVD/advisory discovery) |
| CVE-2026-150885 | `acf-extended` | `<= 0.9.2.8` | High | Advertised readme release | [Patchstack CNA](https://patchstack.com/database/wordpress/plugin/acf-extended/vulnerability/wordpress-acf-extended-plugin-0-9-2-8-privilege-escalation-vulnerability?_s_id=cve) | — (NVD/advisory discovery) |
| CVE-2026-150907 | `wp-travel-engine` | `<= 6.9.2` | Critical | Advertised readme release | [Patchstack CNA](https://patchstack.com/database/wordpress/plugin/wp-travel-engine/vulnerability/wordpress-wp-travel-engine-plugin-6-9-2-sql-injection-vulnerability?_s_id=cve) | — (NVD/advisory discovery) |
| CVE-2026-150940 | `relevanssi-live-ajax-search` | `<= 2.6` | Critical | Advertised readme release | [Patchstack CNA](https://patchstack.com/database/wordpress/plugin/relevanssi-live-ajax-search/vulnerability/wordpress-relevanssi-live-ajax-search-plugin-2-6-sql-injection-vulnerability?_s_id=cve) | — (NVD/advisory discovery) |
| CVE-2026-150953 | `vikbooking` | `<= 1.8.23` | High | Advertised readme release | [Patchstack CNA](https://patchstack.com/database/wordpress/plugin/vikbooking/vulnerability/wordpress-vikbooking-hotel-booking-engine-pms-plugin-1-8-23-broken-authentication-vulnerability?_s_id=cve) | — (NVD/advisory discovery) |

CNA severity is retained except CVE-2024-5333 and CVE-2025-12841, whose Medium
5.3 ratings come from CISA ADP enrichment in their CVE records. Meta Box
CVE-2019-14793 uses NVD's Medium 6.5 CVSS 3.0 enrichment with `PR:L`, verified
through the [NVD API](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-14793).
Its minimum WordPress role is unresolved.

## Source conflicts and prerequisite limits

- **Yoco CVE-2025-13801:** CNA says through **3.9.0**. Nuclei's 3.8.8 cap is not
  used, so 3.8.9 and 3.9.0 are included.
- **RestroPress CVE-2025-9209:** the current publishing Wordfence advisory gives
  **3.0.0–3.2.1**, fixed in **3.2.2**. Historical CVEProject CNA JSON still says
  through 3.1.9.2. The implementation uses the live publishing-CNA interval and
  explicitly preserves this discrepancy in findings, rather than treating the
  conflicting historical JSON as newer evidence.
- **Meta Box CVE-2026-39468:** the CNA narrative and Patchstack require
  **Contributor or higher** access, despite the inconsistent CVSS `PR:N` field.
  Findings retain the role prerequisite and Medium 6.8 advisory severity.
- **Everest Forms CVE-2026-3296:** an unauthenticated attacker can submit a form
  value, but an **administrator views stored form entries** before deserialization.
  Maximum impact requires a usable gadget chain. The Nuclei template's passive
  label does not justify its serialized OAST POST; it is not reproduced here.
- **Burst CVE-2026-8181:** only **3.4.0–3.4.1.1** matches, and an administrator
  username is required. Affected SVN tags were unavailable. Allowed headings
  come from the vendor's fixed-version commit and current trunk; older unverified
  variants remain inconclusive.
- **The Events Calendar CVE-2026-49772:** the introduction version **6.15.12**
  is enforced; earlier versions are not swept into this CVE's interval.
- **Geo Mashup:** CVE-2026-2416 ends at **1.13.17**; CVE-2026-4060 extends through
  **1.13.18** because other map-rendering/template paths remained affected after
  the AJAX fix. The two profiles never share an inferred fixed boundary.
- **Canto:** remote inclusion/code execution requires `allow_url_include`;
  local inclusion to code execution also requires suitable attacker-controlled
  readable PHP content. **WP User Manager** has a similar includable-file
  prerequisite for escalation beyond LFI.
- **JetFormBuilder CVE-2026-119481 and Uncanny Toolkit CVE-2026-65555:** both
  are unauthenticated privilege-escalation advisories (CVSS 3.1 9.8). The public
  records do not disclose the vulnerable route or request body, so only the
  advertised release is checked; no plugin endpoint is called and no account is
  created.
- **Security For WooCommerce CVE-2026-100109:** affected **1.0.10–1.0.16** with
  **no known fix**. The vendor readme heading changes from **Ultimate Security
  For WooCommerce** (1.0.10–1.0.15) to **Security For WooCommerce** (1.0.16), so
  both exact headings are allowed. The 1.0.16 tag's main PHP still declares
  `Version: 1.0.15`, while its readme says `Stable tag: 1.0.16`. Both versions
  fall inside the affected interval, so the mismatch changes nothing; it is an
  instance of the documented readme-versus-deployed-code gap, not evidence that
  the 1.0.16 tag contains a fix.
- **Listdom CVE-2026-126756:** the Wordfence CNA describes unauthenticated
  deserialization through **6.4.0**, fixed in **6.5.0**. Code execution in the
  published chain needs an administrator-published `[listdom-dashboard]` page,
  default-enabled guest registration and profile image upload, and a crafted
  serialized gadget chain in `post_content`; none of those are probed. The check
  reports only the advertised readme release and never calls `lsd_ajax_search`,
  registers an account, uploads a file or sends a serialized payload.
- **Infocob CRM Forms CVE-2026-130636:** the Wordfence CNA describes
  unauthenticated arbitrary file upload through **2.7.0**, fixed in **2.7.1**
  (CWE-434, CVSS 3.1 9.8). The check reports only the advertised readme release;
  it never uploads a file or invokes the vulnerable submission handler that
  reaches `SubmissionLog::persistOneFile`. Actual code
  execution additionally depends on a reachable upload path, a served upload
  directory and web-server execution (the plugin's Apache `.htaccess` deny rule
  is ineffective on nginx, IIS or Apache with `AllowOverride None`).
- **Sunshine Photo Cart CVE-2026-142461:** the Wordfence CNA describes an
  authorization bypass through **3.8.3**, fixed in **3.8.4** (CWE-862, CVSS 3.1
  7.5). The plugin grants an unscoped `read_private_posts` capability, so the
  public `/wp/v2/posts` REST endpoint can return private posts and pages to an
  unauthenticated caller. The advisory describes brute-forcing sequential
  attachment IDs through `comment_post_ID` until it finds one whose parent is a
  private `sunshine-gallery`; the check never exercises this path. The check
  reports only the advertised readme release; it never requests private posts
  or enumerates attachment IDs.
  Actual disclosure additionally depends on an installed and activated plugin,
  a private gallery with a public attachment, and the capability grant reaching
  the REST endpoint.
- **VikAppointments Services Booking Calendar CVE-2026-145201:** the Wordfence
  CNA describes unauthenticated arbitrary file upload to remote code execution
  through **1.2.24**, fixed in **1.2.25** (CVSS 3.1 9.8). The
  `media.dropupload` and `configuration.mailpreview` AJAX tasks reach
  `getTemplate` without a capability check. Setting `option=other` rewrites the
  dispatched hook name to an unregistered one, so the capability pre-dispatch
  callback never runs and the `media.dropupload` /
  `configuration.mailpreview` task handler is reached directly. The nonce check
  does not stop an anonymous caller: a valid nonce is printed in the HTML of any
  page that renders the `[vikappointments view="employeeslist"]` shortcode. The
  check reports only the advertised readme release; it never requests the AJAX
  tasks, extracts a nonce or uploads a file. Execution additionally depends on a
  public shortcode page, a served upload directory and an executable file
  handler. The same **1.2.25** release also fixes CVE-2026-151959, an
  unauthenticated SQL injection (CVSS 3.1 7.5); that CVE is not registered
  separately here.
- **User Frontend CVE-2026-135648:** the Wordfence CNA describes unauthenticated
  privilege escalation to account takeover through **4.3.15**, fixed in
  **4.3.16** (CVSS 3.1 9.8). The `submit_post` protected-shortcode guard makes a
  literal `stripos()` search for `[wpuf-registration`. The save path also runs
  `strip_shortcodes()` before `wp_insert_post()`. A nested payload such as
  `[wpuf-reg[caption]istration role="editor"]` therefore survives the guard and
  is stored as a live registration shortcode. The advisory's unauthenticated
  rating holds only when the non-default `guest_post` option is enabled; a
  default installation needs at least a subscriber-level session to submit post
  content. The check reports only the advertised readme release; it never
  submits posts, registers accounts or invokes the form.
- **KiviCare CVE-2026-146736:** the Wordfence CNA describes generic SQL
  injection in the `appointmentStartDate` parameter through **4.5.6**, fixed in
  **4.5.7** (CWE-89, CVSS 3.1 7.5). KiviCare's appointment API builds
  a query from the caller-supplied value without preparation, so an attacker
  who can reach the route can append SQL and read data from the WordPress
  database. The advisory's unauthenticated rating holds only when KiviCare
  patient self-registration is enabled (default-on after the General settings
  page is saved) or WordPress "Anyone can register" is on; otherwise a
  Patient-level or higher account is required. The check reports only the
  advertised readme release; it never registers accounts, calls the appointment
  route or sends an SQL payload.
- **ACF Extended CVE-2026-150885:** the Patchstack CNA describes unauthenticated
  improper privilege management through **0.9.2.8**, fixed in **0.9.3**
  (CWE-269, CVSS 3.1 7.3). The advisory publishes no endpoint, request or proof
  of concept, and the 0.9.3 changelog describes form field-restriction and
  validation hardening without naming a privilege-escalation sink. The check
  reports only the advertised readme release; it never submits a form,
  registers an account, changes a role or calls any plugin endpoint.
- **WP Travel Engine CVE-2026-150907:** the Patchstack CNA describes
  unauthenticated blind SQL injection through **6.9.2**, fixed in **6.9.3**
  (CWE-89, CVSS 3.1 9.3). The advisory publishes no parameter or proof of
  concept, and the 6.9.3 vendor changelog lists CSRF and stored-XSS fixes but
  not the SQL injection. The CNA's fixed release is therefore retained without
  claiming a specific query; the check never sends an SQL payload, calls a
  search or booking route, or reads private records. WP Travel Engine ships
  `README.txt`, not `readme.txt`; the profile sets that exact path.
- **Relevanssi Live Ajax Search CVE-2026-150940:** the Patchstack CNA describes
  unauthenticated blind SQL injection through **2.6**, fixed in **2.7**
  (CWE-89, CVSS 3.1 9.3). The 2.7 changelog is unusually explicit: it calls the
  release a major security update that stops a serious SQL injection and
  replaces direct request-argument passing with an allowlist. The check reports
  only the advertised readme release; it never sends an SQL payload, submits a
  live-search request or reads private records. Actual exploitation also depends
  on Relevanssi core and the live-search route being active.
- **VikBooking CVE-2026-150953:** the Patchstack CNA describes unauthenticated
  authentication bypass by alternate name through **1.8.23**, fixed in
  **1.8.24** (CWE-289, CVSS 3.1 7.5; confidentiality high, integrity and
  availability none). The advisory publishes no request or proof of concept.
  The 1.8.24 source adds an administrator capability check before an existing
  customer record can be matched by email and name, which is consistent with the
  alternate-name classification. The check reports only the advertised readme
  release; it never submits a booking, registers or logs in as any account, or
  reads customer or reservation data.
- Data/configuration prerequisites remain unknown: password-protected Events
  Calendar events; SureForms notification metadata; WPBookit customer records;
  Bookit payment options; WooCommerce document/template processing; GEO my WP
  boundary search; and WP Ticket's front-end search hook.

## Avada owner inventory

CVE-2026-8713 is **not registered as a remote detector**. There is no verified
public installed-version signal. The inventory dispatcher accepts this normalized
owner evidence, gathered for the same deployment from trusted administration or
WP-CLI/main plugin headers:

```json
[
  {
    "product": "Avada Builder",
    "plugin_slug": "fusion-builder",
    "version": "3.15.3",
    "active": true,
    "published_form": true,
    "form_saves_to_database": true
  }
]
```

```sh
python -m agent.utils.inventory inventory.json
```

All three flags must be explicit booleans, not missing values, strings, or
integers. Any verified false prerequisite yields `not_matched` for the supplied
configuration. A canonical release through 3.15.3 with all three prerequisites
true yields `potential_exposure`; 3.15.4 or later yields `not_matched` for the
supplied release. A numeric release between the affected maximum and fixed
release is inconclusive. Wrong product/slug, custom builds, explicit conflicting
evidence, and absent prerequisites are inconclusive. Asset query strings never
supply the installed version. This offline assessment makes no network requests,
independently authenticates no inventory, and emits no supplied private fields.
See the [publishing Wordfence advisory](https://www.wordfence.com/blog/2026/06/critical-unauthenticated-arbitrary-file-deletion-vulnerability-patched-in-avada-builder-wordpress-plugin/).

## Readme identity provenance

Exact headings were checked at current trunk and representative affected tags,
not every historical release. The test fixture
`tests/exploits/fixtures/wordpress_readme_headers.json` preserves all 70 fetched
header excerpts and the SHA-256 of each full source readme. Tests exercise each
heading through the public detector, including version boundaries and unchanged
vendor header whitespace. The KiviCare readme opens with the plain plugin name
rather than a `=== ... ===` heading; that real-readme identity variant is the
reason `parse_readme` accepts either exact first-line form. The reviewed source revision for candidate discovery
is [Nuclei fef763cd6e1da264eca8668741edef52faa743f6](https://github.com/projectdiscovery/nuclei-templates/tree/fef763cd6e1da264eca8668741edef52faa743f6).

- **CVE-2024-5333 / `the-events-calendar`:** [trunk](https://plugins.svn.wordpress.org/the-events-calendar/trunk/readme.txt); [tags/6.8.2](https://plugins.svn.wordpress.org/the-events-calendar/tags/6.8.2/readme.txt).
- **CVE-2023-3452 / `canto`:** [trunk](https://plugins.svn.wordpress.org/canto/trunk/readme.txt); [tags/3.0.4](https://plugins.svn.wordpress.org/canto/tags/3.0.4/readme.txt).
- **CVE-2025-12536 / `sureforms`:** [trunk](https://plugins.svn.wordpress.org/sureforms/trunk/readme.txt); [tags/1.13.1](https://plugins.svn.wordpress.org/sureforms/tags/1.13.1/readme.txt).
- **CVE-2026-2416 / `geo-mashup`:** [trunk](https://plugins.svn.wordpress.org/geo-mashup/trunk/readme.txt); [tags/1.13.17](https://plugins.svn.wordpress.org/geo-mashup/tags/1.13.17/readme.txt).
- **CVE-2025-69411 / `ioncube-tester-plus`:** [trunk](https://plugins.svn.wordpress.org/ioncube-tester-plus/trunk/readme.txt); [tags/1.3](https://plugins.svn.wordpress.org/ioncube-tester-plus/tags/1.3/readme.txt).
- **CVE-2025-13801 / `yoco-payment-gateway`:** [trunk](https://plugins.svn.wordpress.org/yoco-payment-gateway/trunk/readme.txt); [tags/3.9.0](https://plugins.svn.wordpress.org/yoco-payment-gateway/tags/3.9.0/readme.txt).
- **CVE-2025-9209 / `restropress`:** [trunk](https://plugins.svn.wordpress.org/restropress/trunk/readme.txt); [tags/3.2.1](https://plugins.svn.wordpress.org/restropress/tags/3.2.1/readme.txt).
- **CVE-2025-12841 / `bookit`:** [trunk](https://plugins.svn.wordpress.org/bookit/trunk/readme.txt); [tags/2.5.0](https://plugins.svn.wordpress.org/bookit/tags/2.5.0/readme.txt).
- **CVE-2026-8181 / `burst-statistics`:** [trunk](https://plugins.svn.wordpress.org/burst-statistics/trunk/readme.txt); [commit/2488d3fa54045e7e5342b0445b9f6b5eaac9ea7c](https://raw.githubusercontent.com/Burst-Statistics/burst-statistics/2488d3fa54045e7e5342b0445b9f6b5eaac9ea7c/readme.txt).
- **CVE-2025-13773 / `woocommerce-delivery-notes`:** [trunk](https://plugins.svn.wordpress.org/woocommerce-delivery-notes/trunk/readme.txt); [tags/5.8.0](https://plugins.svn.wordpress.org/woocommerce-delivery-notes/tags/5.8.0/readme.txt).
- **CVE-2026-9290 / `wp-user-manager`:** [trunk](https://plugins.svn.wordpress.org/wp-user-manager/trunk/readme.txt); [tags/2.9.17](https://plugins.svn.wordpress.org/wp-user-manager/tags/2.9.17/readme.txt).
- **CVE-2026-1980 / `wpbookit`:** [tags/1.0.8](https://plugins.svn.wordpress.org/wpbookit/tags/1.0.8/README.txt); [trunk](https://plugins.svn.wordpress.org/wpbookit/trunk/README.txt).
- **CVE-2026-39468 / `meta-box`:** [trunk](https://plugins.svn.wordpress.org/meta-box/trunk/readme.txt); [tags/5.11.1](https://plugins.svn.wordpress.org/meta-box/tags/5.11.1/readme.txt).
- **CVE-2019-14793 / `meta-box`:** [trunk](https://plugins.svn.wordpress.org/meta-box/trunk/readme.txt); [tags/4.16.2](https://plugins.svn.wordpress.org/meta-box/tags/4.16.2/readme.txt).
- **CVE-2026-4060 / `geo-mashup`:** [trunk](https://plugins.svn.wordpress.org/geo-mashup/trunk/readme.txt); [tags/1.13.18](https://plugins.svn.wordpress.org/geo-mashup/tags/1.13.18/readme.txt).
- **CVE-2026-49772 / `the-events-calendar`:** [trunk](https://plugins.svn.wordpress.org/the-events-calendar/trunk/readme.txt); [tags/6.16.2](https://plugins.svn.wordpress.org/the-events-calendar/tags/6.16.2/readme.txt).
- **CVE-2026-52715 / `geo-my-wp`:** [trunk](https://plugins.svn.wordpress.org/geo-my-wp/trunk/readme.txt); [tags/4.5.5](https://plugins.svn.wordpress.org/geo-my-wp/tags/4.5.5/readme.txt).
- **CVE-2026-9848 / `wp-ticket`:** [trunk](https://plugins.svn.wordpress.org/wp-ticket/trunk/readme.txt); [tags/6.0.4](https://plugins.svn.wordpress.org/wp-ticket/tags/6.0.4/readme.txt).
- **CVE-2026-3296 / `everest-forms`:** [trunk](https://plugins.svn.wordpress.org/everest-forms/trunk/readme.txt); [tags/3.4.3](https://plugins.svn.wordpress.org/everest-forms/tags/3.4.3/readme.txt).
- **CVE-2026-119481 / `jetformbuilder`:** [trunk](https://plugins.svn.wordpress.org/jetformbuilder/trunk/readme.txt); [tags/3.6.7.1](https://plugins.svn.wordpress.org/jetformbuilder/tags/3.6.7.1/readme.txt).
- **CVE-2026-65555 / `uncanny-learndash-toolkit`:** [trunk](https://plugins.svn.wordpress.org/uncanny-learndash-toolkit/trunk/readme.txt); [tags/3.8.2](https://plugins.svn.wordpress.org/uncanny-learndash-toolkit/tags/3.8.2/readme.txt).
- **CVE-2026-100109 / `ultimate-security-for-woocommerce`:** [trunk](https://plugins.svn.wordpress.org/ultimate-security-for-woocommerce/trunk/readme.txt); [tags/1.0.16](https://plugins.svn.wordpress.org/ultimate-security-for-woocommerce/tags/1.0.16/readme.txt); [tags/1.0.10](https://plugins.svn.wordpress.org/ultimate-security-for-woocommerce/tags/1.0.10/readme.txt).
- **CVE-2026-126756 / `listdom`:** [trunk](https://plugins.svn.wordpress.org/listdom/trunk/readme.txt); [tags/6.4.0](https://plugins.svn.wordpress.org/listdom/tags/6.4.0/readme.txt).
- **CVE-2026-130636 / `infocob-crm-forms`:** [trunk](https://plugins.svn.wordpress.org/infocob-crm-forms/trunk/readme.txt); [tags/2.7.0](https://plugins.svn.wordpress.org/infocob-crm-forms/tags/2.7.0/readme.txt); [changeset 3810990](https://plugins.trac.wordpress.org/changeset/3810990/infocob-crm-forms/trunk/admin/classes/SubmissionLog.php).
- **CVE-2026-142461 / `sunshine-photo-cart`:** [trunk](https://plugins.svn.wordpress.org/sunshine-photo-cart/trunk/readme.txt); [tags/3.8.3](https://plugins.svn.wordpress.org/sunshine-photo-cart/tags/3.8.3/readme.txt); [tags/3.8.4](https://plugins.svn.wordpress.org/sunshine-photo-cart/tags/3.8.4/readme.txt); [3.8.3 `misc.php`](https://plugins.trac.wordpress.org/browser/sunshine-photo-cart/tags/3.8.3/includes/functions/misc.php#L653).
- **CVE-2026-145201 / `vikappointments`:** [trunk](https://plugins.svn.wordpress.org/vikappointments/trunk/readme.txt); [tags/1.2.24](https://plugins.svn.wordpress.org/vikappointments/tags/1.2.24/readme.txt); [tags/1.2.25](https://plugins.svn.wordpress.org/vikappointments/tags/1.2.25/readme.txt); [1.2.23 `media.php`](https://plugins.trac.wordpress.org/browser/vikappointments/tags/1.2.23/admin/controllers/media.php#L215); [1.2.23 `dispatcher.php`](https://plugins.trac.wordpress.org/browser/vikappointments/tags/1.2.23/libraries/adapter/event/dispatcher.php#L258).
- **CVE-2026-135648 / `wp-user-frontend`:** [trunk](https://plugins.svn.wordpress.org/wp-user-frontend/trunk/readme.txt); [tags/4.3.15](https://plugins.svn.wordpress.org/wp-user-frontend/tags/4.3.15/readme.txt); [tags/4.3.16](https://plugins.svn.wordpress.org/wp-user-frontend/tags/4.3.16/readme.txt); [4.3.14 `Frontend_Form_Ajax.php`](https://plugins.trac.wordpress.org/browser/wp-user-frontend/tags/4.3.14/includes/Ajax/Frontend_Form_Ajax.php#L256); [4.3.14 `wpuf-functions.php`](https://plugins.trac.wordpress.org/browser/wp-user-frontend/tags/4.3.14/wpuf-functions.php#L5574).
- **CVE-2026-146736 / `kivicare-clinic-management-system`:** [trunk](https://plugins.svn.wordpress.org/kivicare-clinic-management-system/trunk/readme.txt); [tags/4.5.6](https://plugins.svn.wordpress.org/kivicare-clinic-management-system/tags/4.5.6/readme.txt); [tags/4.5.7](https://plugins.svn.wordpress.org/kivicare-clinic-management-system/tags/4.5.7/readme.txt); [4.5.6 `KCQueryBuilder.php`](https://plugins.trac.wordpress.org/browser/kivicare-clinic-management-system/tags/4.5.6/app/baseClasses/KCQueryBuilder.php#L620).
- **CVE-2026-150885 / `acf-extended`:** [trunk](https://plugins.svn.wordpress.org/acf-extended/trunk/readme.txt); [tags/0.9.2.8](https://plugins.svn.wordpress.org/acf-extended/tags/0.9.2.8/readme.txt); [tags/0.9.3](https://plugins.svn.wordpress.org/acf-extended/tags/0.9.3/readme.txt).
- **CVE-2026-150907 / `wp-travel-engine`:** [trunk](https://plugins.svn.wordpress.org/wp-travel-engine/trunk/README.txt); [tags/6.9.2](https://plugins.svn.wordpress.org/wp-travel-engine/tags/6.9.2/README.txt); [tags/6.9.3](https://plugins.svn.wordpress.org/wp-travel-engine/tags/6.9.3/README.txt).
- **CVE-2026-150940 / `relevanssi-live-ajax-search`:** [trunk](https://plugins.svn.wordpress.org/relevanssi-live-ajax-search/trunk/readme.txt); [tags/2.6](https://plugins.svn.wordpress.org/relevanssi-live-ajax-search/tags/2.6/readme.txt); [tags/2.7](https://plugins.svn.wordpress.org/relevanssi-live-ajax-search/tags/2.7/readme.txt); [2.7 `class-relevanssi-live-search-client.php`](https://plugins.trac.wordpress.org/browser/relevanssi-live-ajax-search/tags/2.7/includes/class-relevanssi-live-search-client.php#L93).
- **CVE-2026-150953 / `vikbooking`:** [trunk](https://plugins.svn.wordpress.org/vikbooking/trunk/readme.txt); [tags/1.8.23](https://plugins.svn.wordpress.org/vikbooking/tags/1.8.23/readme.txt); [tags/1.8.24](https://plugins.svn.wordpress.org/vikbooking/tags/1.8.24/readme.txt); [1.8.24 `cpin.php`](https://plugins.trac.wordpress.org/browser/vikbooking/tags/1.8.24/site/helpers/cpin.php#L711).

## Deferred candidates

The 2026-12-20 window also contained three candidates that cannot be validated
yet, plus two runnable candidates deferred behind this batch:

- **Gravity Forms CVE-2026-152596** (unauthenticated arbitrary file download,
  CVSS 3.1 7.5, Patchstack lists it as known to be exploited, fixed 3.1.0.3;
  [advisory](https://patchstack.com/database/wordpress/plugin/gravityforms/vulnerability/wordpress-gravity-forms-plugin-3-1-0-3-arbitrary-file-download-vulnerability?_s_id=cve)).
  Gravity Forms is a premium, licence-gated plugin, so no affected or fixed
  package and no public readme exist outside a paid licence; neither the
  heading nor the tag interval can be established without inventing evidence.
  Deferred until a legitimate fixture is available.
- **Melhor Envio CVE-2026-150243** (unauthenticated missing authorization in
  `get_payload`, CVSS 3.1 5.3; [advisory](https://www.vulncheck.com/advisories/melhor-envio-through-3-2-0-unauthenticated-missing-authorization-in-get-payload-ajax-action)). A read-only handler-presence oracle is feasible,
  but the free plugin ships `readme.md`, while the reader and the WordPress
  fingerprint agent use `readme.txt`/`README.txt`; binding it needs a separate
  readme-filename change and validation first.
- **JSON API User CVE-2026-152319** (unauthenticated privilege escalation,
  CVSS 3.1 9.8, `<= 4.1.4`; [advisory](https://patchstack.com/database/wordpress/plugin/json-api-user/vulnerability/wordpress-json-api-user-plugin-4-1-4-privilege-escalation-vulnerability?_s_id=cve)). The wordpress.org release is still 4.1.4 and no
  fixed tag is published, while the only meaningful confirmation would create
  an account. Deferred pending a fixed release and a non-state-changing oracle.
- **Church Admin CVE-2026-150849** (unauthenticated PHP object injection,
  CVSS 3.1 9.8, fixed 5.1.17;
  [advisory](https://patchstack.com/database/wordpress/plugin/church-admin/vulnerability/wordpress-church-admin-plugin-5-1-16-php-object-injection-vulnerability?_s_id=cve))
  and **Fluent Support CVE-2026-148780** (unauthenticated broken
  authentication, CVSS 3.1 6.5, fixed 2.5.2;
  [advisory](https://patchstack.com/database/wordpress/plugin/fluent-support/vulnerability/wordpress-fluent-support-plugin-2-5-1-broken-authentication-vulnerability?_s_id=cve)) are
  recorded as the next batch candidates. Their wordpress.org active-install
  base is smaller than the four shipped here (~100k for `acf-extended`, ~20k
  for `wp-travel-engine`, ~7k each for `relevanssi-live-ajax-search` and
  `vikbooking`), so active-install prevalence places them below this batch despite
  Church Admin's 9.8 severity.

**CVE-2025-2558** and **CVE-2026-3326** concern WordPress themes. Neither is
implemented or counted as covered by this plugin batch. Separate verified theme
identity/version evidence is needed before adding them.

No KEV, active exploitation, malware, or exploitation-success claims are inferred
from Nuclei tags. Lack of a remote finding remains inconclusive for deployed-code
security.
