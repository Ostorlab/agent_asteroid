<h1 align="center">Agent Asteroid</h1>

<p align="center">
<img src="https://img.shields.io/badge/License-Apache_2.0-brightgreen.svg">
<img src="https://img.shields.io/github/languages/top/ostorlab/agent_asteroid">
<img src="https://img.shields.io/github/stars/ostorlab/agent_asteroid">
<img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg">
</p>

**Agent Asteroid is an open-source scanner for known, remotely exploitable vulnerabilities.**
It checks internet-facing IP addresses, domains and links for the products and
versions associated with those vulnerabilities, using non-destructive probes
that do not change appliance configuration and change application data only
through the bounded state each check documents: inserting the webhook row an
accepted delivery produces, tagged with the scanner's own probe name and
spool_id (CVE-2026-73689); writing a single uniquely named file in the
application's own file-manager root and requesting its deletion in the same
run (CVE-2026-32855); leaving one `ostorlab-probe-<random>` file next to a
vulnerable dcm4che SCP's storage directory without deleting it
(CVE-2026-144471); leaving the authenticated session and successful
`login_attempts` row that a confirmed spoofed Snipe-IT login creates
(CVE-2026-156125); leaving the forged `sid` session that a confirmed Webmin PAM
login creates open on the server until Webmin's session timeout, while both
failed login attempts count toward Webmin's `blockhost_failures` counter
(CVE-2026-156569); leaving the administrator session that a confirmed
empty-password TimeTracker SAML login creates open on the server until
TimeTracker expires it (CVE-2026-161356); counting one failed LDAP/Active
Directory bind for the real `admin` login on each wrong-password control, so
repeated scans can lock that account (CVE-2026-163740); leaving any
server-side MCP session that a stateful `initialize` response allocates until
the server expires it (CVE-2026-155815, CVE-2026-81735);
leaving the anonymous PHP session that each Adminer login-page read allocates
until PHP's session garbage collection expires it (GHSA-ppcf-545x-q33p);
leaving the bounded `mo_otp_*` site transients (12-hour expiry) and an
anonymous PHP session that each miniOrange login-OTP probe creates
(CVE-2026-106610); leaving one throwaway wallet user row that an OpenLearnX
wallet-login probe POST creates (CVE-2026-163975), even if the response is
lost or fails validation; or
opening the short-lived relay client session that the `/api/version`
response closes (CVE-2026-86036); or creating and then deleting one random `ostorlab-probe-<random>` MCP server entry on Data-Analysis-Agent through its MCP API, where a failed cleanup can leave that one entry (CVE-2026-163973). One check is crash-capable: the Hamlib
control-daemon check (CVE-2026-157251/157252/157253) kills an affected daemon
with one oversized parser command, taking it offline until a supervisor or
operator restarts it. It is also one of the scanners in the [Ostorlab KEV agent
group](https://github.com/Ostorlab/KEV), which adds Nuclei, Tsunami, Nmap and
Metasploit coverage.

Checks that need more than a metadata read stay within these constraints:

- **CVE-2026-163975 (OpenLearnX wallet-login signature verification bypass):** sends anonymous `GET` and JSON `POST` requests only — at most nine under one 20-second deadline, three per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root): one landing `GET`, one missing-signature control `POST` and one wallet-login probe `POST` — with a 64 KiB landing cap and 16 KiB probe caps. For each base it reads `GET <base>/` and requires HTTP 200 JSON with `status` `OpenLearnX Professional Dashboard API` and the `comprehensive_stats`, `health` and `unique_certificates` endpoint paths, recording the root `version` string but never gating on it. It sends `POST <base>/api/auth/wallet-login` with a random wallet address and a fresh message but no signature and requires HTTP 400 with a JSON `error` string; then it sends one POST reusing that same address, message and timestamp with an arbitrary 65-byte signature and reports only when that answers HTTP 200 JSON `success: true` with a well-formed three-segment JWT whose header carries `alg` and whose `sub` equals the returned bounded `user.user_id` and `user.wallet_address` equals the random address. The pre-3.0.1 `verify_wallet_signature()` stub always returns true, so any signature is accepted for the submitted wallet address; fixed 3.0.1 (commit `3361a43`) recovers the signer and answers HTTP 401 `Invalid signature`, and a fixed backport keeping the old root version is still rejected. On a vulnerable instance the probe POST creates or updates one wallet user row for that random address even if the response is lost or fails the JWT checks (fixed 3.0.1+ rejects the signature before the database write). It sends no credential or cookie, follows no redirect, does not use or retain the issued token and confirms arbitrary-signature acceptance at the endpoint only, not any later authenticated action or takeover of an existing account; deployments whose origin serves only the separate frontend are not attributed. Only a missing-signature control (HTTP 400), a bound JWT subject, a bounded safe user id and the matching returned wallet address are accepted; a control that is answered 200, a non-JWT token, a wrong subject, an unsafe or oversized user id or a mismatched wallet address is not reported. See [docs/cve-2026-163975.md](docs/cve-2026-163975.md).
- **CVE-2026-163955 (Sozoro Bridge unauthenticated gallery listing):** anonymously requests the attributed Bridge's `/health` and `/version` documents (API-key auth required, semver release below 1.162.2) and the gallery list filtered to a random `/ostorlab-<16 hex>` project, reporting only when that answers HTTP 200 JSON `{"images":[]}` while a random missing path answers HTTP 404. At most twelve anonymous GETs across three candidate bases under one 20-second deadline; it sends no credential, cookie or body, downloads no image, lists no stored entry, follows no redirect and changes no state, so it confirms the gallery list route rather than a symlink API-key disclosure or command execution. See [docs/cve-2026-163955.md](docs/cve-2026-163955.md).
- **CVE-2026-163973 (Data-Analysis-Agent unauthenticated MCP server registration):** sends at most two anonymous GETs per candidate base and, on an attributed base, one anonymous POST, one anonymous GET and one anonymous DELETE (at most fifteen requests) from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) under one 20-second discovery deadline with a 256 KiB landing/list cap and 8 KiB health/create/delete caps; once create answers 2xx, the cleanup DELETE is sent outside that deadline with its own 5-second timeout. It attributes the product from `GET <base>/` (HTTP 200 HTML with `Intelligent Analysis Agent` inside `sb-brand-tagline`, `data-i18n="app.title"`, `data-action="addMcpServer"` and `/static/js/theme_bootstrap.js`) and `GET <base>/api/health` (HTTP 200 JSON `ok: true`, `service: business-analytics-agent`, `status: healthy`). It then sends `POST <base>/api/mcp/servers` with a random `ostorlab-probe-<16 hex>` id and the harmless allow-listed `python3 --version` stdio command, requires HTTP 201 with `ok: true` and that server id, and requires `GET <base>/api/mcp/servers` to list the created stdio entry. On confirmation it requests `DELETE <base>/api/mcp/servers/<id>` and records the cleanup status; once the create POST is dispatched it attempts cleanup even if the response is lost or not 2xx or listing does not confirm the entry, and reports nothing unless both confirm. A fixed 1.7.2 build answers HTTP 403 `local_access_denied` to remote `/api/` requests and is not reported; the landing asset version is recorded but not gated, so a fixed backport retaining an old banner is a clean negative. The probe persists one bounded stdio MCP server entry, which the MCP manager starts through the harmless allow-listed `python3 --version` interpreter (which exits), never sends a credential, cookie or command-hijacking environment, follows no redirect and reads no other server entry; it confirms unauthenticated stdio MCP registration, not arbitrary command execution. See [docs/cve-2026-163973.md](docs/cve-2026-163973.md).
- **CVE-2026-163961 (TrailSnap unauthenticated task API access):** sends anonymous `GET` requests only — at most eighteen under one 20-second deadline, up to six per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root): up to two discovery reads (`<base>/.well-known/trailsnap` then `<base>/discovery`), then on the advertised `<base>/api` root a task-type read (and, if it matches, the empty task-list and missing-path control reads), otherwise a single task-type read before falling back to the raw base for its task-type, empty task-list and missing-path control reads — with an 8 KiB discovery cap, 32 KiB task-type cap, 4 KiB task-list cap and 2 KiB control cap. For each base it attributes TrailSnap from the public discovery marker: HTTP 200 JSON `{"code":0,"msg":"success","data":{...}}` with `service: trailsnap` and `api_path: /api` (a valid semver release above 0.23.1, or 0.23.1 without a pre-release suffix, is not probed; a 0.23.1 pre-release is probed behaviourally with its reported release; an unparseable or missing release is recorded as `unknown` and still probed). Under that base it requires `GET <api>/tasks/types` to answer HTTP 200 JSON with the task-type contract including the known `SCAN_FOLDER`, `PROCESS_BASIC` and `GENERATE_THUMBNAIL` types, `GET <api>/tasks/?limit=0` to answer HTTP 200 JSON `{"code":0,"msg":"success","data":[]}`, and `GET <api>/ostorlab-<16 hex>.missing` to answer HTTP 404. The `limit=0` request returns no stored task row; the check reads only the static task-type list and the empty page. It sends no credential, cookie or request body, follows no redirect and changes no state, and it confirms missing authentication on the `/tasks` router, not exposure of any stored task, photo id or server file path, or task cancellation, retry or deletion. A fixed 0.23.1 build is stopped at the version gate before any task request is sent, and a fixed backport that keeps a 0.23.0 version string answers HTTP 401 on `/tasks/types`; neither is reported. See [docs/cve-2026-163961.md](docs/cve-2026-163961.md).
- **CVE-2026-163974 (Data-Analysis-Agent unauthenticated proxy-image server-side request forgery):** sends anonymous `GET` requests only — at most twelve under one 20-second deadline, four per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root): one landing GET, one direct health GET, one missing-path control GET and one loopback-health probe GET — with a 256 KiB landing cap, 8 KiB direct-health cap and 16 KiB proxy caps. For each base it reads `GET <base>/` and requires HTTP 200 HTML with the Data-Analysis-Agent landing markers (`Intelligent Analysis Agent` inside `sb-brand-tagline`, `data-i18n="app.title"`, `data-action="addMcpServer"` and `/static/js/theme_bootstrap.js`), then reads `GET <base>/api/health` and requires the product's healthy JSON document (`ok: true`, `service: business-analytics-agent`, `status: healthy`). Under that base it asks the proxy to fetch a random missing path on the target's own loopback API (`GET <base>/api/proxy-image?url=<scheme>://127.0.0.1:<port><base>/api/ostorlab-<16 hex>.missing`, using the scanned target's scheme) and requires the answer not to be the product health document, then asks the same proxy for the target's loopback health document (`GET <base>/api/proxy-image?url=<scheme>://127.0.0.1:<port><base>/api/health`) and reports only when that answers HTTP 200 whose bounded body parses as the product's health JSON document, even though the vulnerable proxy labels it `image/jpeg`. The landing `?v=v<release>` asset version is recorded but never a gate; a fixed 1.7.2 build answers HTTP 403 `local_access_denied` to a non-loopback `/api/` request, or HTTP 400 `URL not allowed: local/private network URLs are not allowed` when the request arrives over loopback (a local prefix-stripping proxy) and `validate_outbound_url()` refuses the loopback target, and a fixed backport retaining `v1.7.1` banners is a clean negative. It sends no credential, cookie or request body, follows no redirect, reads no cloud metadata or other internal service and changes no state; it confirms unauthenticated loopback fetch through `proxy_image()`, not access to any other internal service. Deployments whose backend listens on a different local port than the scanned one are not reported and are a recorded limitation. See [docs/cve-2026-163974.md](docs/cve-2026-163974.md).
- **CVE-2026-163906 (NocoBase plugin-static path traversal):** sends anonymous `GET` requests only — at most nine under one 20-second deadline, three per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) — with a 128 KiB landing cap and 8 KiB file/control caps. For each base it reads `GET <base>/` and requires HTTP 200 HTML carrying the NocoBase runtime configuration markers `window['__nocobase_public_path__']`, `window['__nocobase_api_base_url__']` and `window['__nocobase_api_client_storage_prefix__']`. Under that base it requests a random missing file through the raw plugin-static traversal shape (`GET <base>/static/plugins/../etc/ostorlab-<random>.missing`) and requires HTTP 404 or 410, keeping the control on the same `..` package segment so it exercises the traversal shape without reading an existing file and rejects a catch-all that serves a file for every traversal path; then it requests `GET <base>/static/plugins/../etc/hostname` with the literal `..` preserved on the wire and reports only when the response is HTTP 200 with a `Content-Disposition` header containing `filename="hostname"` and a body matching `\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\r?\n?\Z`. NocoBase before 2.2.57 resolves the unvalidated `..` package segment to the filesystem root and serves files outside the plugin directory; 2.2.57 (commit `d58fb598`) rejects the raw path and confines the resolved path to the plugin's public directory, so the missing-file control and the hostname read both answer 404. A dot-segment-normalising reverse proxy never forwards the traversal, whatever the NocoBase build. It requests no AES key, JWT secret, database, configuration or other private file, sends no credential, cookie or request body, follows no redirect and changes no state, and discards the file body after the hostname-shape check. See [docs/cve-2026-163906.md](docs/cve-2026-163906.md).
- **CVE-2026-163931 / CVE-2026-163932 / CVE-2026-163933 / CVE-2026-163934 (CloudCmd editor static path traversal in edward, dword, deepword and qword):** sends anonymous `GET` requests only — at most nine under one 20-second deadline, three per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root), with a 128 KiB landing cap and 8 KiB file/control caps. For each base it reads `GET <base>/` (must answer HTTP 200 `text/html`) and attributes one package from the shipped standalone landing markers: `<title>Edward</title>` plus `<script src="/edward/edward.js"></script>`, `<title>Dword</title>` plus `<script src="/dword/dword.js"></script>`, `<title>Deepword</title>` plus `<script src="/deepword/deepword.js"></script>`, or `<title>Dword</title>` plus `<script src="/qword/qword.js"></script>` (a landing that matches no package, or more than one package, is not attributed). Under that base it requests a random missing file through the package's route prefix with literal `..` segments (`GET <base>/edward/<12×../>etc/ostorlab-<16 hex>.missing`, with `/edward` swapped for the attributed package's route prefix) and requires HTTP 404 or 410; it then requests `GET <base>/edward/<12×../>etc/hostname` (same prefix substitution) and reports only for HTTP 200 with a hostname-shaped body (at most 253 characters, alphanumeric at both ends, ASCII letters, digits, dots and hyphens only, plus an optional trailing LF, CR or CRLF). Each package's `staticFn()` normalized `DIR_ROOT + req.url` without checking containment, so `..` escaped the package directory; the fixed releases (edward 16.0.7, dword 16.0.7, deepword 11.0.4, qword 1.1.26) normalized `DIR_ROOT` and return 404 outside it. The check is behavioural and never version-gated. It requests no `/etc/passwd`, configuration, credential or other product file, sends no credential, cookie or request body, follows no redirect, discards the body and changes no state; it confirms the unauthenticated traversal response, not disclosure of any specific secret. See [docs/cloudcmd-editor-traversal.md](docs/cloudcmd-editor-traversal.md).
- **CVE-2026-156503 (TranslatePress unauthenticated SQL comment injection in `trp-ajax.php`):** sends anonymous `GET` and form `POST` requests only — at most fifteen under one 20-second deadline, five per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root): one landing `GET`, one control `POST` and up to three locale-pair `POST`s — with a 128 KiB landing cap and 32 KiB probe caps. For each base it reads `GET <base>/` and requires HTTP 200 HTML carrying the TranslatePress plugin asset path `/wp-content/plugins/translatepress-multilingual/`; it derives up to two default locale candidates — the `translatepress-<locale>` body class first, then the normalised `<html lang>` value — and up to two translation locales from the plugin flag image paths and `hreflang` alternates, recording the asset `?ver=` release but never gating on it. It sends `POST <base>/wp-content/plugins/translatepress-multilingual/includes/trp-ajax.php` with `action=trp_get_translations_domchanges`, a random `originals` entry, the default locale as `original_language` and a random missing locale ending `--` as `language`, requiring the endpoint's JSON `error` answer; a fixed 3.4.4+ build answers `TranslatePress Error: Invalid language code` here and is not reported. It then sends the same request with a configured translation locale suffixed by `--` (for example `ro_RO--`), which comments out the `WHERE original IN (...) AND status != 0` clause in the 3.4.3 unquoted dictionary table query, and reports only when that answers HTTP 200 JSON array (rows returned regardless of the random original, or an empty array when the table has no rows) instead of the fixed invalid-language rejection. It sends no credential or cookie, follows no redirect and changes no state; row contents are discarded and only the row count (or a truncated-array note) is recorded. A fixed 3.4.4/3.4.5 build or a fixed backport keeping the 3.4.3 banner is a clean negative; a landing without configured translation languages, a missing endpoint, a non-JSON response and catch-all array/error lookalikes are not reported. It confirms the unauthenticated dictionary disclosure through the SQL comment injection, not the Apache `wp-login.php` `%0A` reset-email capture path, nor any specific reset key or account takeover. See [docs/cve-2026-156503.md](docs/cve-2026-156503.md).
- **CVE-2026-163495 (ComfyUI-Login static-file-suffix authentication bypass):** sends anonymous `GET` requests only — at most nine under one 20-second deadline, three per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) — with a 16 KiB login-page cap and 2 KiB userdata caps. For each base it reads `GET <base>/login` and requires HTTP 200 HTML with a `ComfyUI Login` title (case-insensitive), the `comfy-modal` class, the `form_login` form and the `ComfyUI-Login` marker string, then requires an anonymous request for a random missing userdata name ending `.json` (`GET <base>/api/userdata/<random>.json`) to answer HTTP 401 JSON with the plugin's `Authentication required.` error, confirming the login gate is active. It reports only when the same random missing name ending `.js` (`GET <base>/api/userdata/<random>.js`) answers HTTP 404 instead of the 401 refusal (a proxy-level 404 is indistinguishable from the handler's missing-file response), matching the pre-1.0.1 static-suffix exemption fixed by commit `27a6d03` (1.0.1), which restricts the exemption to `aiohttp` static resources. The random name does not exist, so the check requests no existing user file and reads no workflow, setting or other user data; it sends no credential, cookie or request body, follows no redirect and changes no state, and it confirms the authentication exemption on the userdata route, not a specific file disclosure. A plugin-less ComfyUI instance answers `/login` 404 and fails attribution, an attributed login page whose `.json` control returns 404 instead of the plugin's 401 refusal is not reported, and a fixed 1.0.1 build answers 401 to both. The legacy `/userdata/` route and other affected routes are recorded limitations. See [docs/cve-2026-163495.md](docs/cve-2026-163495.md).
- **CVE-2026-106610 (miniOrange OTP Verification WordPress plugin passwordless login OTP phone destination spoofing):** sends at most one anonymous `GET` and one anonymous `POST` per candidate base from the shared deployment-prefix walk (at most three bases, deepest first and always ending at the origin root), six requests total under one 20-second deadline, with a 256 KiB landing cap stopped early once the markers are read and an 8 KiB probe cap. It reads `GET <base>/` and requires HTTP 200 HTML carrying the `miniorange-otp-verification` plugin asset path, the plugin's page-localised `moEmailFallback` object with a valid nonce, and a `movarlogin` object whose `skipPwdCheck` is truthy (OTP-only login), recording the advertised plugin asset version but never gating on it. Under that base it sends one `POST <base>/` form request (`mo_external_popup_option=miniorange-ajax-otp-generate`, that nonce and the deliberately invalid `user_phone=1`) and reports only when the HTTP 200 JSON answer has `result: error` and the plugin's `WPOTPERR015` invalid-phone error code, showing the request-supplied value reached the phone verification logic without a bound user or ownership proof; a 5.5.8 build, or a fixed backport that keeps the 5.5.7 version string, answers the unbound request with its generic error before validating any phone, an unregistered plugin answers its miniOrange account error, and a 2FA site without OTP-only login is not reported. It never sends a valid phone number or an OTP, sends no cookie or credential, follows no redirect and establishes no authenticated session; the POST makes the plugin store its bounded `mo_otp_*` site transients (nine values plus their expiration rows, 12-hour expiry) and start an anonymous PHP session, both left for normal expiry or garbage collection. It confirms the request-supplied phone acceptance, not an OTP delivery or account takeover, and does not independently establish whether the configured WordPress login verification channel is phone or email; an OTP-only site configured for email still reaches the plugin's phone validation because the handler always creates a phone challenge. See [docs/cve-2026-106610.md](docs/cve-2026-106610.md).
- **CVE-2026-163740 (Dolibarr ERP CRM LDAP empty-password authentication bypass):** sends `GET` requests only — at most fifteen under one 20-second deadline, nine unauthenticated and up to six carrying a Basic authorization header for the login `admin` (an empty password and a fixed synthetic wrong password) — with 64 KiB landing and 16 KiB WebDAV caps. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) it reads `GET <base>/` (then `/index.php` only when `/` is not a Dolibarr login page) and requires the Dolibarr login page: the `actionlogin` input with value `login`, a Dolibarr product marker (`dolibarr.org`, `dolibarr_logo` or `theme/dolibarr`), and either a `<title>` carrying `@ <release>` or the `Dolibarr.setContextVars` runtime block with a `DOL_VERSION` value. Under the attributed base it requests `GET <base>/dav/fileserver.php` without a credential and requires HTTP 401 with a `WWW-Authenticate` Basic realm naming `Dolibarr` and `WebDAV` plus a SabreDAV body; it then requests the same endpoint with Basic credentials for the default login `admin` and an empty password and requires HTTP 200 or 207 with a SabreDAV response (`X-Sabre-Version` header or SabreDAV body). Finally it requests the same endpoint with Basic credentials for `admin` and a fixed synthetic wrong password and requires HTTP 401 with the same Dolibarr challenge, so an endpoint that accepts any password is rejected. It reports only when the empty password is accepted while the wrong password is refused; a build containing the fix (`5d83bee`, PR #44939) returns 401 for the empty password, and when the DAV module is disabled the route renders the login page without the challenge. The landing release is recorded but is not a gate, so a fixed backport that keeps an old banner is a clean negative. It never establishes a browser session, reads no file content and reports no record, sends no cookie or request body, follows no redirect and changes no application state; it confirms the empty-password WebDAV authentication bypass, not the use of a resulting session or the SOAP, API-login or OpenID-enabled web-login paths. The wrong-password control sends one failed Basic authentication for the real `admin` login, so an LDAP/Active Directory directory counts it and repeated scans can lock that account; the probe follows no response, reads no document and keeps no session. See [docs/cve-2026-163740.md](docs/cve-2026-163740.md).
- **CVE-2026-163630 (ImageMagick WebGUI authentication bypass via published default JWT secret):** sends anonymous or locally minted synthetic-token GETs only. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) it reads `GET <base>/health` (then `<base>/api/health`, 8 KiB) and requires HTTP 200 JSON with `status` `healthy` and `service` `imagemagick-webgui-api`; the Next.js frontend's `imagemagick-webgui-frontend` health document is not the backend. It requires anonymous `GET <base>/api/projects/` (8 KiB) to answer HTTP 401 JSON detail `Authentication required`, so an open-by-design instance is rejected, and requires a token for user id 1 signed with an unrelated secret to be refused the same way. It then mints short-lived HS256 tokens for user ids 1 through 3 from the 20 published default values recorded by the upstream fix (the compose and config defaults first, then the docs and legacy examples) and reports only when `GET <base>/api/projects/` answers HTTP 200 with a JSON content type and a body beginning `{"projects": [` for the token's user id. At most 192 GETs (64 per candidate base) under one 30-second deadline with 8 KiB caps; no redirect, retry, stored credential, cookie, request body or state change, and no project, user or account data is parsed or retained. It confirms the published-default-secret authentication bypass, not the terminal-mode file-write chain that follows sign-in. A fixed 1.1.10 build, or a fixed backport that still ships the published value in its config or docs but replaces the signing key with a random database value, is a clean negative; an open instance (`REQUIRE_LOGIN=false`) and a private `JWT_SECRET` are also clean negatives. Deployments whose only account has an id above 3, or scans that reach only the Next.js frontend port without a same-origin backend route, are recorded limitations. See [docs/cve-2026-163630.md](docs/cve-2026-163630.md).
- **CVE-2026-19490 (Citrix NetScaler ADC/Gateway SAML nFactor authentication bypass):** sends at most four anonymous requests under one 20-second deadline. It attributes NetScaler from the login-page `GET /logon/LogonPoint/tmindex.html` Content-Security-Policy tokens (`citrixng://`, `com.citrix.nsgclient://`, `nsgcepa://`, `/nscsp_violation/report_uri`) or landing markers on that logon response (a `Citrix NetScaler`/`NetScaler` Server header, `ELS-NETSCALER` cookie, or case-insensitive `NetScaler`/`NETSCALER-<release>` body marker), with one fallback `GET /` applying the same CSP-token and landing-marker checks only when the logon response carries none. It then sends one anonymous `POST /cgi/samlauth` form request with a `RelayState` base64-decoding to a validated-safe 20-byte value (`ctx=` plus 16 NUL bytes) and, only when that answers HTTP 500 / `43524`, a same-length control (`ctx=` plus 16 `A` bytes). It reports only when the probe answers HTTP 500 carrying internal error `43524` and the control answers HTTP 200 `Malformed Assertion`; a patched build answers the probe with `Malformed Assertion` and is never sent the control, while the finding is withheld on a flat 500/`43524`, a generic 43549 error, a 404, a redirect, a timeout or an unresolved control. It never sweeps `RelayState` lengths, never sends a session-producing or crash-capable length, sends no credential or cookie, follows no redirect, changes no state and discards each response body; 64 KiB response caps apply. The appliance is proprietary, so the development fixture is a protocol-faithful mock with an independent oracle and real-device validation pending. See [docs/cve-2026-19490.md](docs/cve-2026-19490.md).
- **CVE-2026-163463 (Librarr unauthenticated OPDS library listing and book download):** sends anonymous `GET` requests only. For each candidate base — the scanned path's up to two ancestor prefixes, deepest first, then the origin root — it reads `GET <base>/api/health` (16 KiB) and `GET <base>/` (16 KiB) and requires `<title>Librarr</title>` and the `/static/react/librarr.js` asset plus a JSON health document with `status` `ok`, a release in 0.9.0 through 1.4.0 inclusive, integer `library_items` and `sources_enabled`, a `go_version` starting `go` and integer `uptime_seconds`. It requires `GET <base>/api/library` (8 KiB) to answer HTTP 401 JSON `Authentication required` so an open-by-design instance is rejected, then requires `GET <base>/opds/books` (64 KiB) to answer HTTP 200 `application/atom+xml` with the `urn:librarr:library` acquisition feed, `My Library`, an acquisition link relation whose `type` is `application/atom+xml;profile=opds-catalog;kind=acquisition`, `opensearch:totalResults` of at least one and an item `/opds/download/<id>` link. It requests only that advertised id's download with `Range: bytes=0-15` (16 bytes read and discarded) and reports only for HTTP 200/206 with one of the allowed book/audiobook media types (`application/epub+zip`, `application/pdf`, `application/x-mobipocket-ebook`, `application/x-mobi8-ebook`, `audio/mpeg`, `audio/mp4`, `application/x-cbz`, `application/x-cbr`, `application/octet-stream`) and an `attachment` content disposition (bare or with a `filename=`/`filename*=` parameter). At most fifteen anonymous GETs under one 20-second deadline; no credential, cookie, request body, redirect or state change, and no book title, author, filename or content is retained. A fixed auth-configured build (1.4.1 or a backport retaining the old banner) answers 401 on `/opds`; an open instance answers 200 on `/api/library`, and an empty library or out-of-range release is not reported. See [docs/cve-2026-163463.md](docs/cve-2026-163463.md).
- **CVE-2026-162407 (Xnote unauthenticated code-preview file read):** sends anonymous `GET` requests only. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) it reads `GET <base>/note/public` (64 KiB) and requires HTTP 200 with Xnote's public landing markers (`<title>Xnote</title>`, `/_static/js/app.build.js` and `xnote.config.serverHome`); Xnote's `web.py` handlers emit no `Content-Type`, so an empty content type is accepted while an explicit non-HTML type is not. It then requires `GET <base>/code/preview?path=./README.md` (64 KiB) to answer HTTP 200 with the `Xnote | README.md` preview page, the `markdown-input` textarea and the shipped `# Xnote` heading, and reads `GET <base>/code/preview?path=./config/version.txt` (64 KiB), reporting only when that answers HTTP 200 with the `Xnote | version.txt` preview title and a `master-YYYY.MM.DD` or `develop-YYYY.MM.DD` value in the textarea. A random missing file `GET <base>/code/preview?path=./config/ostorlab-<16 hex>.txt` (64 KiB) must answer HTTP 200 with the handler's own `Xnote | ostorlab-<nonce>.txt` title, `markdown-input` textarea and literal `does not exists` message without the version marker, so a catch-all is rejected. The fixed commit answers 303 to `/login` for `/code/preview?path=./config/version.txt` and the missing-file control and is a clean negative; the check is behavioural, so a fixed build retaining an old version banner is not reported. At most twelve anonymous GETs under one 20-second deadline with 64 KiB caps; no redirect, retry, credential, cookie, request body or state change, and no database, note, session or other user data is requested or retained. See [docs/cve-2026-162407.md](docs/cve-2026-162407.md).
- **CVE-2026-162563 (XWiki Platform ActionFilter WEB-INF path traversal):** sends anonymous `GET` requests only. It attributes XWiki Platform from its public REST root (`version` plus a `/rest/wikis` link, `Accept: application/json`) or, when REST is disabled, from its `data-xwiki-*` page attributes or its licence footer, trying at most three context candidates. It then requires a direct `GET <context>/WEB-INF/web.xml` not to return the deployment descriptor, and sends `GET <context>/bin/view/Main/WebHome?action_..%2FWEB-INF%2Fweb.xml%3F` with the encoded parameter name preserved on the wire; it reports only when that answers HTTP 200 with an XML content type, an XML declaration, and both `<web-app` and `<display-name>XWiki</display-name>`. A random non-existent `WEB-INF/ostorlab-<nonce>.xml` through the same parameter shape must not return the descriptor; a redirect, timeout, transport error or unresolved control withholds the finding. At most nine anonymous GETs under one 20-second deadline with 128 KiB response caps and no redirects or retries; no credential, cookie, request body or state change. It never requests `xwiki.cfg`, `hibernate.cfg.xml` or any other product data and discards the fetched body after the marker check. The REST release is recorded but is not a gate, so a fixed backport that keeps an old banner is a clean negative. See [docs/cve-2026-162563.md](docs/cve-2026-162563.md).
- **CVE-2026-162879 (Magic OpenAI download unauthenticated file read):** sends anonymous `GET` requests only. For each of at most three candidate bases (the scanned path's up to two ancestor prefixes, deepest first, then the origin root) it reads `<base>/magic/system/ping` (8 KiB) and requires HTTP 200 with a JSON content type and Magic's `{"result":"success"}` document, then reads `<base>/magic/system/openai/download-txt?file=README.md` (16 KiB) and requires HTTP 200, a `text/plain` content type, an attachment content disposition and both shipped README markers (`# Folder for PDF documents`, `OpenAI Machine Learning model`). Under the attributed base it reads `<base>/magic/system/openai/download-txt?file=../../../../system/openai/download-txt.get.hl` (64 KiB) and reports only when that answers as the same text/plain attachment with the handler's own source markers (`Returns the specified OpenAI training TXT file to the client.`, `/etc/system/openai/pdf/` and `io.stream.open-file`), so four `../` segments reached the `files/` root. The random missing plain filename `ostorlab-<16 hex>.txt` (64 KiB), requested through the same `download-txt?file=` route, must answer HTTP 500 with a JSON content type and the product's own `Guru meditation` error; a redirect, timeout, transport error or unresolved control withholds the finding. It never requests `files/config/appsettings.json`, `files/data/magic.db` or any credential or setting, retains no body content and changes no state; it confirms the unauthenticated file read, not the JWT-forgery and code-execution chain. At most twelve anonymous GETs under one 20-second deadline; no redirect, retry, credential, cookie or request body. See [docs/cve-2026-162879.md](docs/cve-2026-162879.md).
- **CVE-2026-81735 (ByteDance UI-TARS MCP HTTP servers unauthenticated command execution and file tools):** sends anonymous JSON-RPC `POST` requests only. It sends at most twelve anonymous `POST <base>/mcp` requests in total — four per candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root): an MCP `initialize`, a `notifications/initialized` notification (accepting HTTP 200 or 202), a `tools/list`, and one confirmation — under one 20-second deadline with 64 KiB caps. It attributes the commands server (`serverInfo.name` `Run Commands`) or filesystem server (`secure-filesystem-server`), requires the product tools (`run_command`/`run_script`, or `list_allowed_directories`/`read_file`/`write_file`), and reports the commands server only when a `tools/call` of `run_command` with a random `node -e "console.log(A*B)"` expression returns the computed product (a server that only reflects the request body fails) and the filesystem server only when the read-only `list_allowed_directories` call returns at least one allowed directory (the paths are discarded). It replays an `Mcp-Session-Id` header when the server sets one; on a stateful server each answered `initialize` allocates a server-side MCP session that the check leaves for the server to expire. It writes no file, sends no credential or cookie, follows no redirect and reads no file content; the command probe executes only a Node arithmetic expression. The `serverInfo` release is recorded but not gated; fixed releases 1.2.30 / `mcp-http-server` 1.2.5 bind loopback by default, and a fixed release explicitly bound to `0.0.0.0` still answers. See [docs/cve-2026-81735.md](docs/cve-2026-81735.md).
- **CVE-2026-162000 (upload-server-1 unauthenticated management APIs):** sends anonymous `GET` requests only. For each of at most three candidate bases (the scanned path's up to two ancestor prefixes, deepest first, then the origin root) it reads `<base>/api/config` (8 KiB) and requires HTTP 200 with a JSON content type, a boolean `isInAdminMode` and a non-empty string `logFile`; it then requires `<base>/api/log-watcher/log` (256 KiB) to return a JSON array of strings and `<base>/api/command-executor/command` (256 KiB) to return a JSON array, both HTTP 200, so the management APIs answer without a credential. It reads `<base>/api/log-watcher/log/size?absolutePath=<logFile>` (4 KiB) and requires HTTP 200 with an integer `sizeInBytes`, which shows the log API serves the server's own configured log file. It never reads log content, registers or executes a command, opens a WebSocket, sends a credential or changes state; the finding confirms the missing authentication and, when `isInAdminMode` is true, names the command-registration path the advisory rates as remote code execution without exercising it; the configured `logFile` path is used only for the size query and is not recorded in the finding. A redirect, timeout, transport error, non-JSON body or a non-200 status on any of the four reads (including 401/403 and 404) withholds the finding. At most twelve anonymous GETs under one 15-second deadline. See [docs/cve-2026-162000.md](docs/cve-2026-162000.md).
- **CVE-2026-162432 (Project Nessie anonymous-path dot-segment authentication bypass):** sends anonymous `GET` requests only. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) it reads `GET <base>/nessie-openapi/openapi.yaml` (256 KiB) and requires an OpenAPI document whose `title` is `Nessie API`, whose contact names `Project Nessie` with `projectnessie.org`, and which carries `openapi:`; the `version` field is recorded but is not a gate. It then requires the direct `GET <base>/api/v2/config` to answer HTTP 401, so authentication is enabled and the endpoint is protected. A random missing `GET <base>/nessie-openapi/../api/v2/ostorlab-<nonce>` through the same raw shape must answer 400/404, so a catch-all is rejected. It then requests `GET <base>/nessie-openapi/../api/v2/config` with the raw path preserved on the wire (repeating the matching encoded control and traversal with `%2e%2e` if the literal form is refused) and reports only when that answers HTTP 200 `application/json` with Nessie's own v2 configuration document (`defaultBranch`, `minSupportedApiVersion`, `maxSupportedApiVersion` and `specVersion`). At most fifteen anonymous GETs under one 20-second deadline with a 256 KiB OpenAPI cap, a 32 KiB traversal-config cap and 8 KiB direct/control caps; no redirect, retry, credential, cookie, request body or state change, and the configuration body is discarded after the decision markers. A fixed 0.110.2 build (or a fixed backport with an old banner) answers 401 on the traversal, or 400 when the HTTP layer rejects the ambiguous path, and is a clean negative; a deployment with authentication disabled answers 200 on the direct request and is not reported. See [docs/cve-2026-162432.md](docs/cve-2026-162432.md).
- **CVE-2026-15978 / CVE-2026-15977 (SGLang pre-1.0 unauthenticated control plane):** sends anonymous requests only. It reads `GET <base>/server_info` (then `/get_server_info`, 256 KiB) for up to three candidate bases (the scanned path's up to two ancestor prefixes, deepest first, then the origin root) and attributes SGLang from a `model_path` string, an `internal_states` list, an integer `tp_size`, a `dtype` string and one of `tokenizer_path`, `served_model_name` or `launch_command` (recording a bounded PEP 440 `version` when present); when `/server_info` is not attributed it falls back to the public `/model_info` or `/get_model_info` document (64 KiB), requiring a `model_path` string, a `served_model_name` string or list, boolean `is_generation`, and one of `tokenizer_path`, `architectures` or `model_type`. From `/server_info` it records, but never reproduces, the names of the `api_key`, `admin_api_key` and `ssl_keyfile_password` fields whose string value is not `<redacted>` (nor `""`, `none`, `null` or `********`), and the `--api-key`, `--admin-api-key` or `--ssl-keyfile-password` flags in `launch_command` whose value is not one of those redaction tokens and does not start with `--`. For each attributed base it then sends one anonymous `POST <base>/get_weights_by_name` with the JSON body `{"name":"__ostorlab_sglang_weight_probe__"}` (8 KiB response cap); a JSON 200/400/500 object body is the handler answer and a JSON 422 object body is the request-validation answer (the key gate did not refuse either), while 401/403 is the key-gated answer, a 404 means the route is absent, a 405 means POST is refused on it, and an empty body, a non-JSON content type or a redirect is not evidence either. At most 12 anonymous GETs and 3 anonymous POSTs under one 20-second deadline, with no redirect, retry, credential, cookie or state change; the synthetic name cannot match a served weight and the response body is discarded. The verdict is behavioural, so a 0.5.x build with the redaction and route gating backported is a clean negative. It never requests the four weight-update and transfer routes the advisory names (`/init_weights_update_group`, `/update_weights_from_distributed`, `/init_weights_send_group_for_remote_instance`, `/send_weights_to_remote_instance`), so a server that drops `/get_weights_by_name` while leaving them open goes unreported. See [docs/cve-2026-15977-15978.md](docs/cve-2026-15977-15978.md).
- **CVE-2026-162586 (Pika agent install-script command injection):** sends anonymous `GET` requests only. It tries at most three candidate bases — the scanned path's up to two ancestor prefixes, deepest first, then the origin root — reading `GET <base>/api/config` (64 KiB) at each, and requires Pika's runtime document: an `apiVersion` string, a `system` object whose `version` equals `legacySystemConfig.Version` and whose `logo` is `/api/logo`, `system.nameEn`/`system.nameZh` strings with at least one non-empty, `theme.id`/`theme.version` strings, and a `features` object. Under the attributed base, `GET <base>/api/agent/install.sh` (4 KiB) must answer HTTP 400 with the exact `token不能为空` refusal. It then requests `GET <base>/api/agent/install.sh?token=<encoded>` (256 KiB) with a token that closes the quoted `download_url` value and appends `echo PIKA_<12 hex>`, and reports only when the returned `text/plain` bash script carries the shipped `pika-agent` and `/api/agent/downloads/agent-` markers and its `download_url` line runs that canary. At most five anonymous GETs under one 20-second deadline; no redirect, retry, credential, cookie, request body or state change, and the returned script is never executed. The `/api/config` release is recorded but is not a gate, so a fixed backport that keeps a 0.3.0 banner is a clean negative; an unconfigured install URL, a fixed 0.3.1 build and a safely quoted script are not reported. See [docs/cve-2026-162586.md](docs/cve-2026-162586.md).
- **CVE-2026-162577 (Youtube-dl-REST subtitle locale command injection):** sends anonymous requests only — one landing GET per candidate base (at most three) and, on each attributed base, up to three `POST /y2b/subtitle` JSON requests (a normal-locale baseline, one payload whose `locale` closes the single-quoted `--sub-lang` argument and runs `sleep 4`, and a trailing normal-locale control), at most twelve requests in total. All requests share one 30-second deadline with a 24 KiB landing cap and 8 KiB body caps; no redirect, retry, credential, cookie or state change. The only injected command is `sleep`: it reads no file, contacts no host and changes no state. The finding rests on the injected request taking at least three seconds and at least three seconds longer than the baseline control, with the trailing control answering in under three seconds again — with all three responses carrying the product's own `{"success":false}` refusal and no vulnerability-specific body marker used; see [docs/cve-2026-162577.md](docs/cve-2026-162577.md).
- **CVE-2026-162435 (Pangolin semicolon path-rule bypass):** sends anonymous GETs only — one attribution control GET, then for each of 12 common Bypass Auth prefixes one direct-child GET and, only when that child reaches the backend, one `/<prefix>/..;/<control leaf>` GET (at most 25 GETs). Each request has a 15-second timeout and a 64 KiB body cap; no shared deadline is enforced, so the worst case is about 375 seconds. No redirect, retry, credential, cookie, request body or state change. The control leaf is random and matches no real protected document: its response is fetched only through the traversal, compared with the direct-child response, and discarded. The finding confirms the path-rule bypass, not disclosure of a specific document; see [docs/cve-2026-162435.md](docs/cve-2026-162435.md).
- **CVE-2026-160445 (Mouthful OAuth-only password-login bypass):** sends at
  most six anonymous requests per candidate base — five unauthenticated probes
  plus one cookie-bearing read of `/v1/admin/threads` — across at most two
  candidate bases (twelve requests in total) under one shared 12-second
  deadline, with 16 KiB config/thread-list and 4 KiB per-login response caps.
  It reads the public `/v1/admin/config` (the exact three-field OAuth-only
  object) and `/v1/client/config`, requires `/v1/admin/threads` without a
  cookie to answer `401`, signs in with an empty password (then the documented
  `somepassword` sample only if needed, so at most two login attempts), and
  requires the returned `mouthful-session` cookie to read the same thread list
  with `200`. It discards the thread-list body after the JSON-array prefix
  check (at most 16 KiB is fetched); no thread title, comment, account or
  credential is parsed, logged or retained, no cookie is kept after the probe,
  and no server-side state is written — `mouthful-session` is a signed
  stateless cookie keyed from `adminPassword`, so the administrator session
  the target issued remains valid until Mouthful's session expiry. The finding
  reports the public `disablePasswordLogin` flag, at most eight `oauthProviders`
  names, each truncated to 32 characters with any character outside
  `[A-Za-z0-9._-]` replaced by `_`, the HTTP status of the login attempt that
  returned the session, and the admin thread-list read HTTP status; it confirms
  an administrator session, not a specific stored value.
- **CVE-2026-160403 (m3u editor unauthenticated network playlist):** sends
  anonymous GETs only. Attribution reads `GET /`, follows at most one
  redirect hop regardless of origin (the shipped panel redirects to `/login`),
  and requires the final 200 page to be same-origin and carry the
  `Login - m3u editor` title, the `m3u editor logo` image and the
  `https://github.com/m3ue/m3u-editor` project link. It first
  requests `/networks/<id>/playlist.m3u` for user ids 1 through 3, and after a
  matching playlist sends one control `GET /networks/987654321/playlist.m3u`.
  A 200 playlist answered for the control id rejects a catch-all playlist
  server; a 200 response that is not a playlist does not. It reports only an
  HTTP 200 response whose Content-Type carries
  `mpegurl` or `m3u` (the shipped `audio/x-mpegurl`), starting with `#EXTM3U`
  and carrying an `#EXTINF` line with `tvg-id="network-<network-id>"`
  followed by a `/network/<uuid>/stream.<format>` URL line. It never requests
  a stream, EPG document or media integration, keeps only the playlist URL,
  user id, channel count and control status, and changes no
  state. All requests share one 15-second deadline, with 64 KiB landing,
  128 KiB playlist and 8 KiB control caps, and nothing is retried; a redirect
  on the playlist route, or a transport error, timeout or redirect on the
  control, is inconclusive and emits nothing. Bodies are read only up to the
  caps, so markers or playlist lines beyond a cap are not seen.
- **CVE-2026-115737 (Bigship REST API protected-route bypass):** sends
  anonymous GETs and one empty anonymous POST. It reads the same-origin REST
  index, the exact `bigship-rest-api` readme (which must open with the
  `Bigship REST API` heading and advertise a release in 1.0.3 through 1.0.10;
  the 1.0.8 tag still advertises 1.0.7) and a random missing static path that
  must answer 404/410. It then sends one `POST
  <base>/wp-json/bigshiprestapi/v1/update-order-tracking` with the JSON body
  `{}` and reports only when the handler's own `400` answer
  `Order ID and tracking number are required.` proves the permission callback
  let the request through. The request carries no credential, token, user id,
  order id or tracking value; it never calls the key-generation, regeneration
  or revocation routes, reads no key, and changes no state. One shared
  15-second deadline (the final 7 seconds are reserved for the confirming
  POST), 64 KiB body cap, no redirect and no retry.
- **CVE-2026-159131 (Reva `/sciencemesh/discover` SSRF):** applies to
  plain-HTTP origins only and sends anonymous GETs and POSTs — at most
  `GET <origin>/.well-known/ocm` (or `/ocm-provider`), one
  `GET <origin>/sciencemesh/federations`, one
  `POST <origin>/sciencemesh/discover` with `{}`, up to two loopback POSTs
  (`http://127.0.0.1:<port>`, `http://localhost:<port>`) and one closed-port
  control `http://127.0.0.1:1` — within 64 KiB body caps and one shared
  20-second deadline (per-request waits clamped to the remaining budget, POST
  connect capped at 5 seconds); the only request bodies are the documented `{}`
  and `{"domain": ...}` JSON objects; no credential, cookie, file read,
  cloud-metadata request or state change, no raw response body is echoed, and
  only the parsed loopback `inviteAcceptDialog` URL is retained.
- **CVE-2026-159621 (MStore API `blog/dynamic` non-public post disclosure):**
  sends anonymous GETs only across at most four candidate bases — the scanned
  path's deployment prefixes, deepest first (for paths deeper than the cap, the
  full path plus the shallowest prefixes), then the origin root — where `<base>`
  is one candidate origin-plus-prefix URL. Per candidate base it reads
  `<base>/wp-json/wp/v2/types`, then the same-origin `<base>/wp-json/` REST
  index, which must carry the `wp/v2` namespace, report `home` as `<base>`,
  expose a `/` route `self` link at `<base>/wp-json`, and give a same-origin
  `url` field for `<site>`, the WordPress core/siteurl base that serves
  `wp-content` (it differs from `<base>` on a "WordPress in its own directory"
  install); once the index verifies, it reads the exact MStore API readme at
  `<site>/wp-content/plugins/mstore-api/readme.txt` — which must open with the
  `MStore API - Create Native Android & iOS Apps On The Cloud` plugin heading
  and carry a `Stable tag` below 4.24.1 — for at most 12 attribution GETs. On
  the attributed base it sends one `<base>/wp-json/api/flutter_blog/blog/dynamic`
  control with `url` set to the percent-encoded `<base>/?p=0` that must answer
  the plugin's own `invalid_url` 404 and reads the newest 100 public post ids
  (`_fields=id`); a readable but empty listing falls back to probing ids 1
  through 12. It probes at most the 20 highest-id gaps in that public sequence,
  newest first, followed by the first four ids after the newest public post
  (at most 24 dynamic GETs and 38 anonymous GETs in total). It reports only
  when the route returns HTTP 200 with a record whose integer id matches the
  probe, whose type is `post`, and whose status is `private`, `draft`,
  `pending` or `future`; the post title, content, author and metadata are
  discarded. All reads share one 20-second deadline with 5-second metadata and
  7-second route per-request socket timeouts (each per-request timeout is
  clamped to the remaining shared budget and the connect phase is capped at 5
  seconds; worst case about 25 seconds — the 20-second shared deadline plus at
  most one 5-second connect phase on the final request), a 2 MiB REST-index
  cap, 256 KiB types/readme/control/listing caps and a 1 MiB dynamic-route cap;
  no redirect or retry, and no credential, cookie, body or state change is
  used.
- **CVE-2026-157276 (mcp-memory-service unauthenticated MCP SSE):** sends
  anonymous requests only. `GET <origin>/health` must answer
  `{"status":"ok"}`; one `GET <origin>/sse` must open a
  `text/event-stream` and deliver an `event: endpoint` frame for a
  same-origin `/messages/?session_id=...`; `POST <origin>/messages/?session_id=...`
  for `initialize` (plus `notifications/initialized` and one `tools/list`)
  must answer 202 and the
  stream must name `serverInfo.name` `memory`, carry the
  `hardware_info` capability, report a release below 11.11.0 and list
  `memory_store`, `memory_search`, `memory_harvest` and `memory_ingest`.
  At most five requests, one 20-second shared deadline, 2 KiB health and
  POST caps and a 512 KiB stream cap, no redirect or retry. It never sends
  `tools/call` and reads no memory or host file; the only effect is the
  short-lived anonymous MCP session the `initialize` handshake allocates,
  ended when the probe closes the SSE stream.
- **CVE-2026-156320 (Portkey AI Gateway local log stream):** sends two
  anonymous metadata GETs (`/` for the constant body `AI Gateway says hey!`
  and `/public/` for the local UI title `Portkey AI Gateway`) and then opens
  one anonymous `GET /log/stream`, accepting only HTTP 200,
  `Content-Type: text/event-stream`, `X-Accel-Buffering: no` and the route's
  initial `event: connected` frame. The stream is closed immediately after that
  frame; no proxied request is made and no log record is requested, parsed,
  retained or printed. Three anonymous GETs, one shared 15-second deadline,
  2 KiB stream cap, no redirect, credential, cookie, body or state change.
- **CVE-2026-159334 (HarnessRouter self-hosted default credentials):** sends
  `GET <base>/login` and requires the self-hosted console's exact title,
  `application-name` meta value and self-hosted description; then one
  wrong-password control `POST <base>/api/selfhost/login` that must answer the
  uniform 401 rejection, one `POST` with the published
  `harnessrouter`/`harnessrouter` pair that must answer `{"ok": true}` and a
  well-formed `hr_selfhost` cookie, and `GET <base>/api/selfhost/profile`
  with that cookie that must answer the application's own `user:
  harnessrouter`, `gated: true` and `usingDefaultPassword: true`. At most two
  candidate bases, 20-second shared deadline, 128 KiB page and 16 KiB JSON
  caps, no redirect or retry. The failed-login attempts count toward any
  external rate limit in front of the console (the console itself adds a
  400 ms delay): the wrong-password control, plus the published-pair attempt
  on a fixed or custom-password console that refuses it. The cookie is
  stateless and discarded after the profile read; no management API is called
  and no application state is changed.
- **CVE-2026-159433 (Pinry email disclosure):** sends anonymous GETs only.
  `GET <base>/api/v2/docs/` must carry the `PinryAPI` title, or
  `GET <base>/api/v2/` must return a JSON index naming `pins`, `images`,
  `boards` and `boards-auto-complete`; it then reads at most 20 records from
  each anonymous `/api/v2/pins/` and `/api/v2/boards/` DRF `results` listing
  and reports only when a record's nested `submitter` carries a non-empty
  `username`, a `/api/v2/profile/users/` profile link and a syntactically valid
  email address. At most three candidate bases (the deepest and the shallowest
  non-root prefixes of the scanned path, then the origin root), two attribution
  GETs and two listing GETs per base (at most 12 requests in total), 64 KiB
  attribution and
  256 KiB listing caps, one shared 20-second deadline, no redirects and no
  retries. It retains only the attributed origin, the listing endpoint and the
  leaking record count; no username, address or token is stored or reported.
- **CVE-2026-159152 (facileManager SSH private-key disclosure):** sends
  anonymous GETs and POSTs only. `GET <base>/` attributes facileManager from
  the login page (`facileManager`,
  `fm-modules/facileManager/images/favicon.png`, `id="loginform"`); one
  random-key control `POST <base>/admin-servers.php?ssh=key_priv` repeating
  the same body (`module_name=fmDNS`, `module_type=CLIENT`, `compress=0`) with
  `AUTHKEY=ostorlab-<hex>`, which must not return a serialised private key;
  then, per attributed base, at most four module POSTs (`module_name=fmDNS`,
  `fmDHCP`, `fmFirewall`, `fmWifi` with `module_type=CLIENT`, `compress=0` and
  the constant `AUTHKEY=default`). At most three candidate bases (up to two
  ancestor prefixes, deepest first, then the origin root), one landing GET, one
  random-key control POST and at most four module POSTs per base (at most 18
  requests in total), 64 KiB body caps, one shared 20-second deadline, no
  redirects and no retries. It reports only when a response is a PHP-serialised
  PEM private key, and retains no key material — only the fact that a
  serialised private-key header matched; the key body is never stored, logged
  or reported. It never logs in, changes no state and never connects to a
  managed server.
- **CVE-2026-159153 (Platypush `/resources` traversal):** sends anonymous GETs
  only: up to two `GET <base>/login` (or `/register`) landing reads (32 KiB)
  per candidate base across at most three bases (up to two ancestor prefixes,
  deepest first, then the origin root). One random unconfigured-name control
  per attributed base (`ostorlab-<random>`, three `..%2f` segments, 8 KiB)
  must neither fail nor return the release document. It then sends, for each
  tried resource name — `photos`, `videos` and `music` from the upstream
  example map plus the common `images` synonym — one encoded
  `GET <base>/resources/<name>/` with one to five `..%2f` segments followed by
  `etc%2fos-release` (8 KiB) until one returns the host's non-sensitive
  `/etc/os-release` document (PRETTY_NAME plus ID or VERSION_ID), at most 20
  traversal GETs per attributed base (four names × five depths) and 60 across
  the three bases. One shared 20-second deadline; no redirect or retry; no
  cookie, credential, configuration value, database, session token or
  `/execute` call; no response body is echoed into the finding.
- **CVE-2026-159658 (EMQX Neuron management-API missing authentication):**
  sends anonymous GETs only. For a scan target whose URL path ends in `/web` (a
  trailing slash is ignored), `<base>` is everything before `/web`; for any
  other URL path, including an origin-root target, `<base>` is the empty prefix
  at the origin root. It sends `GET <base>/web/` (HTTP 200 HTML) to attribute
  Neuron from the `Neuron` dashboard title plus the `/web/favicon.ico` reference and a
  `/web/js/app.<hash>.js` bundle reference in the landing HTML, then one
  anonymous `GET <base>/api/v2/auth/basic/users` with no `node` parameter,
  which must answer HTTP 400 with a JSON content type and the exact object
  `{"error":1003}`, and one `GET <base>/api/v2/auth/basic/enable`, the
  JWT-protected control route, which must answer HTTP 401 with a JSON content
  type and the exact object `{"error":1004}`. A deployment with authentication disabled globally does not
  answer the control route with 401 and is not reported. Three GETs per target (one attribution and
  two API reads), a 64 KiB dashboard cap and two 16 KiB API caps, all under one
  shared 10-second deadline; no redirect, retry, node name, username, password,
  token, cookie or state change, and no user record is read or reported.
- **CVE-2026-158987 (goshs command mode missing authentication):** sends
  anonymous GETs only: `<base>/` for attribution and `<base>/?goshs-info` for
  the state read, two GETs per base across at most six bases (five progressive
  mount prefixes plus the origin root), at most 12 GETs in total; reports only
  when the response names goshs (`Server: goshs/<release>` or the landing title
  plus `goshs-logo`) and the info document answers `cli:"true"` with
  `auth:"false"`. 64 KiB info cap and one shared 20-second deadline; no
  redirect, retry, credential, cookie, websocket, command or state change.
- **CVE-2026-159174 (local-content-share /download traversal):** sends
  anonymous GETs only: `GET /` to attribute the product from its exact
  title, heading and manifest link, then one `GET /download/...` request per
  climb depth (one to eight encoded `%2e%2e` segments) ending in
  `etc/os-release`, with the encoding preserved on the wire, and one random
  missing-file control at whichever depth answered; it reports only when the
  200 body carries the release markers (`PRETTY_NAME=` plus a line-start `ID=`
  or `VERSION_ID=`) with no `<html`/`<!doctype html` markup and the control
  answers 404. At most one 32 KiB landing read, eight 8 KiB traversal reads
  and one 8 KiB control inside one shared 20-second deadline; no redirect,
  retry, credential, cookie, uploaded content or mutating route, and no
  response body is echoed into the finding.
- **CVE-2026-158827 (Komodo Core API-key authentication):** sends no real
  credential and no state-changing method. It reads `GET <base>/version` (at
  most three candidate bases: the scanned path, the target path and the origin
  root), which must return a dotted release in 2.0.0 through 2.3.x. For each
  matched base it sends one anonymous `POST <base>/auth/manage` carrying
  `{"type":"GetUserId","params":{}}`, which must answer the product's 401
  `Invalid client credentials`. On the base whose gate answered 401 it sends
  the same read-only body twice with one synthetic non-existent `X-API-KEY`
  under two different synthetic `X-API-SECRET` values, and reports only when
  both answer the product's 404 `No api key with key found`; a 2.3.x build
  that compares the secret and answers the generic 401 to both probes is not
  reported. A 10-second deadline covers attribution (the `/version` reads and
  anonymous gate POSTs), and a separate 10-second deadline covers the two
  confirmation probes, with a 64 KiB body cap, no redirect or retry, no
  cookie, nothing echoed from a response into the finding, and no management
  method that changes state.
- **GHSA-ppcf-545x-q33p (Adminer PDO PostgreSQL NUL truncation):** sends at most
  four base requests per candidate path — the login-page read, a synthetic
  PostgreSQL login with a normal `db` value, a second login-page read for a
  fresh CSRF token, and the same login with a NUL byte in `db` (the login-page
  read alone when the page is not attributed) — against the URL asset's
  `scanned_path` first, then `target.path` only when it differs and
  `scanned_path` produced no finding (up to eight base requests across both
  paths). Both logins set the PostgreSQL server field to the reserved
  non-resolving host `ostorlab-invalid.invalid:65432`, while the HTTP POST goes
  to the candidate Adminer path — the resolved login URL after any same-origin
  redirect on the login-page read; each POST appends `?ext=pdo` with
  `auth[driver]=pgsql`. It follows at most one same-origin redirect for each
  login-page read and each login POST (a GET for a read and for 301/302/303 on
  a POST, a repeated POST with the same form data for 307/308 on a POST; up to
  four follow-ups per candidate path, sixteen requests across both paths at
  most) and caps each response body at 64 KiB within one shared 15-second
  deadline. The probe replays only the target-issued anonymous Adminer session
  cookie between each login-page read and its matching POST so the CSRF token
  validates, and discards its copy of the cookie when the probe session closes;
  the anonymous PHP session the login-page read allocates remains on the target
  until PHP's session garbage collection expires it; the synthetic user name
  and password are probe values, never credentials. No database is contacted
  successfully, no shared library is uploaded, no code is executed and no
  application data or configuration changes. It reports only when the
  control login returns a libpq connection error and the NUL login returns a
  libpq connection-info parse error that differs from the control, which is
  the documented DSN truncation.
- **Credential-bypass checks (in-product public secrets):** a check that
  confirms a public in-product secret is accepted submits only locally minted
  bearer tokens for a fabricated identity to non-sensitive identity, RBAC or
  version-metadata endpoints (such as the read-only `GetVersion` method).
- **Elevated-role detectors (elevated-role claim minting):** a detector that
  proves an elevated role mints that role's claims (for example
  `roles: [public, admin]` with `options.showSettings: true`) and exercises
  them only against the identity endpoint and a non-existent-resource lookup
  that cannot succeed; it never performs an administrative action.
- **CVE-2026-158949 (Daily Stock Analysis SPA fallback):** sends at most 15
  anonymous GETs: up to three `GET <base>/openapi.json` (256 KiB) attribution
  reads — one per candidate base — then, for each attributed base, a
  `GET <base>/` landing read (64 KiB) that answers the SPA document, one
  `GET <base>/%2e%2e/ostorlab-<random>.txt` control (64 KiB cap, read past
  both SPA markers so a product-file marker appended after the SPA document is
  still seen) that must answer 200 with the `dsa-web` title and `id="root"` and
  no product-file marker, and
  `GET <base>/%2e%2e/requirements.txt` (64 KiB) with the encoded dot segments
  preserved, plus one `GET <base>/%2e%2e/main.py` read (64 KiB) when the
  manifest falls through. It reports only when a product-owned non-secret
  file's marker is returned instead of the SPA document; it never requests or
  retains `.env`, a credential or a configuration value; it follows no
  redirect, retries nothing and changes no state. At most three base candidates
  are probed,
  with one shared 20-second deadline.
- **CVE-2026-147178 (WowRevenue coupon list):** sends at most seven anonymous
  GETs: up to four `GET <prefix>/wp-json/` candidate reads (the scanned path's
  deployment prefixes, deepest first, plus the origin root; deep paths keep
  the full path and shallowest prefixes within the cap; each bounded 2 MiB),
  which must answer a same-origin WordPress REST index carrying the `wp/v2`
  namespace,
  `GET <site>/wp-content/plugins/revenue/readme.txt` (capped at the generic
  256 KiB metadata cap), which must open with a `WowRevenue` or
  `WowRevenue - Product Bundles & Bulk Discounts` heading and a single
  `Stable tag` below 2.3.0; one random missing file under the plugin directory
  must answer 404/410 — then one
  `GET <home>/wp-json/revenue/v1/custom-coupons` (bounded 256 KiB). The check
  reports only when that route answers 2xx with a non-empty JSON array whose
  entries each carry a positive numeric `id` and a non-empty `title` string
  (the coupon code); one malformed entry rejects the whole array. `<home>` is
  the base that served the index and `<site>` is the WordPress core directory
  that serves `wp-content`; they differ on a "WordPress in its own directory"
  site. Only the entry count and the first `id` are retained; the coupon codes
  the route returns are discarded. No redirect is followed, nothing is retried,
  the index, readme and missing-file control each time out after 5 seconds and
  the coupon read after 10 seconds, no shared deadline is enforced (worst case
  about 40 seconds), and no coupon is applied, modified or created.
- **CVE-2026-78035 (Gitea Terraform state registry):** sends anonymous GETs
  only: the landing page and `/api/v1/version` for attribution, one
  `/api/v1/repos/search` read (256 KiB) to collect up to three public owners,
  then one random nonexistent Terraform-state request per owner (three at most,
  4 KiB each) and one random-owner control (4 KiB). Attribution and the search
  use three 5-second metadata reads (worst case 15 seconds), and the state
  probes and the control share one 20-second deadline, for a worst case of 35
  seconds. It reports only the state handler's empty-body 404 together with the
  route's own `Not found.` 404, asks for no existing state, reads no state
  content and sends no redirect, credential, cookie or state change.
- **CVE-2026-156554 (Daptin Olric listener):** sends two anonymous GETs — the
  landing `GET /` for attribution (the Daptin admin title plus the
  `github.com/daptin/daptin` project marker) and `GET /api/world?page[size]=1`
  for the JSON:API list envelope — then opens one anonymous TCP connection to
  the port Daptin derives from the scanned HTTP port (`port - 1000` above
  2000, otherwise `port + 1000`) and sends one RESP `STATS` command. It reports
  only when the response is an Olric statistics document with a
  `release_version` string and a non-loopback `member.name` ending in the
  derived port. It sends no credential, cookie, body or mutating command, reads
  no cache value, follows no redirect and retries nothing; 128 KiB landing and
  64 KiB list caps with a 15 s timeout per attribution read, then a 5 s connect
  and a 12 s read deadline with a 64 KiB RESP bulk body cap.
- **CVE-2026-156570 (gpt4free MCP shell_execute exposure):** sends at most
  three anonymous POSTs: a JSON-RPC `initialize` at the scanned mount path,
  `initialize` at the origin only when that path does not answer the handshake,
  then one `tools/list` at whichever path answered — two POSTs when the mount
  path responds, three when the origin fallback answers. It
  reports only when the handshake identifies `gpt4free-mcp-server` with
  `safe_mode=false` and the tool list contains `shell_execute`. It never sends
  `tools/call`, a command or a credential, so it confirms the unauthenticated
  exposure of the shell tool and does not execute anything on the target. A
  key-protected endpoint, a safe-mode server, a different MCP server and a
  malformed response are not reported. All probe requests share a 20-second
  deadline, a 10-second per-request timeout and a 64 KiB body cap; no redirect
  is followed and nothing is retried.
- **CVE-2026-155815 (mcp-python-interpreter `run_python_code` exposure):**
  sends at most three anonymous POSTs to the streamable-HTTP `/mcp` endpoint:
  a JSON-RPC `initialize` at the scanned mount path, `initialize` at the origin
  only when that path does not answer the handshake, then one `tools/list` at
  whichever path answered. An `MCP_TRANSPORT=sse` deployment serves its
  handshake on `/sse` and is not detected. It reports only
  when the handshake identifies `python-interpreter` and the tool list carries
  `run_python_code` (with `execution_mode` and `session_id` inputs) plus
  `list_python_environments`, `run_python_file`, `install_package` and
  `list_sessions`. It never sends `tools/call` or code, so it confirms the
  unauthenticated exposure of the execution primitive and does not execute
  anything on the target. On a stateful deployment, every `initialize` request
  a server answers allocates a server-side MCP session — the fallback path can
  send two, one to the scanned mount path and one to the origin. The detector
  echoes the `Mcp-Session-Id` from the handshake that answered on the single
  `tools/list` request only and leaves any allocated session for the server to
  expire. A different MCP server, a missing companion tool, an
  authenticated proxy and a malformed response are not reported. All probe
  requests share a 20-second deadline, a 10-second per-request timeout and a
  64 KiB body cap; no redirect is followed and nothing is retried.
- **CVE-2026-156577 (Alerta missing authorization):** sends anonymous GETs
  only: `GET <base>/config` to attribute Alerta and read `auth_required` and
  `allow_readonly` (both must be `true`) and `readonly_scopes` (no entry may
  begin with `admin`), then one anonymous `GET /users?page-size=1` per candidate
  base to confirm the users listing envelope. At most three candidate bases
  (the scanned mount prefix, its parent directory and the origin root), one
  configuration read and one users read per base, 64 KiB per body and one shared
  15-second deadline; no redirect, credential, cookie or state change; only the listing's
  integer `total` is retained and account records are never read into the
  finding, logged or reported.
- **CVE-2026-157031 (Redis Commander SSO-only missing authentication):** sends
  anonymous GETs only: `GET <base>/api/v3/openapi.json` to attribute the product
  (its `info.title` must be exactly `Redis Commander API`), `GET
  <base>/api/v3/auth/status` to require `ssoEnabled=true` with
  `signInRequired=false` and `authenticated=false`, then one anonymous `GET
  <base>/api/v3/connections` to confirm the connection-list JSON array (a
  truncated prefix with complete objects still confirms). At most
  four candidate bases (the scanned path's directory and up to two of its
  parent directories — the scanned path itself when it is a single segment or
  ends in `/`, with a trailing route segment or document filename dropped —
  tried deepest first, then the origin root), at most three GETs per base (at
  most 12 anonymous GETs), a 256 KiB cap for the OpenAPI and connection-list
  bodies and 64 KiB for the status body, and one shared 15-second deadline; no
  redirect, credential, cookie or state change; only the number of connections
  is retained and connection hosts, labels and credentials are never read into
  the finding, logged or reported.
- **CVE-2026-158247 (OpenDeepWiki private repository listing):** sends
  anonymous GETs only: `GET <base>/api/system/version` to attribute the
  product (`data.productName` must be exactly `OpenDeepWiki` and the release
  must be below 2.0.7), then one `GET <base>/api/v1/repositories/list` with
  `page=1&pageSize=100` and reports only when the JSON list contains an entry
  whose `isPublic` flag is false; the envelope must carry an `items` array and
  an integer `total`, and one entry without a boolean `isPublic` rejects the
  whole list. At most four candidate bases (the scanned path's directory — or
  the scanned path itself when it is a single segment or ends in `/`, with a
  trailing route segment or document filename dropped — and up to two of its
  parent directories, tried deepest first, then the origin root), at most two
  GETs per base (at most eight anonymous GETs), an 8 KiB version cap and a
  256 KiB list cap, and one shared 20-second deadline; no redirect or retry,
  credential, cookie or state change; only the total, the number of returned
  entries and the number of private entries are retained, and repository
  names, owners and Git URLs are discarded and never logged or reported.
- **CVE-2026-157251 / CVE-2026-157252 / CVE-2026-157253 (Hamlib control-daemon
  stack overflows):** sends the Hamlib text protocol only. It first sends
  `\hamlib_version` and accepts only the exact `rigctl(d), Hamlib <release>`
  banner; if that does not match it sends `+\dump_state` and accepts only the
  rotctld or ampctld protocol/model identity. For rigctld it sends the
  confirming request only when the advertised release is below 4.7.0; rotctld
  and ampctld do not expose a release, so the attributed daemon is probed
  directly. The confirming request is **one 4 KiB whitespace-free parser
  token**; an affected daemon returns no application data and refuses the
  follow-up connection, while a fixed or backported daemon answers `RPRT ...`
  and stays reachable. This probe is **crash-capable**: a positive takes the
  affected rigctld/rotctld/ampctld (and the radio, rotator or amplifier control
  it serves) down until a supervisor or operator restarts it. It executes no
  code, reads no application data, sends no credential and changes no
  configuration. A connection that closes while the daemon still answers, a
  timeout with the daemon still answering, and any `RPRT` answer are not
  reported. At most two benign identity requests, one overflow token and one
  follow-up identity request, with 4 s connect/read timeouts, 10 s identity and
  confirmation deadlines, a 16 KiB banner cap and a 64 KiB state cap; nothing
  is retried, and the follow-up read is a single liveness probe.
- **CVE-2026-156925 (Ikaros unauthenticated Spring Boot Actuator):** sends
  anonymous GETs only: `GET <base>/` to attribute Ikaros from its default home
  page (`<title>Ikaros</title>` and `Ikaros default home page`), `GET
  <base>/actuator` to require a 200 actuator index that advertises at least one
  management-data endpoint (`env`, `configprops`, `logfile`, `heapdump`,
  `threaddump`, `beans`, `loggers`, `sbom` or `metrics`), `GET
  <base>/actuator/info` to corroborate the product
  (`build.group == run.ikaros.server`) and read `build.version`, reporting
  only a parsed release inside 0.11.0–1.2.6 (a 1.2.7+ release with an open
  actuator is a replaced configuration, not this CVE; a missing or unparseable
  release is not reported), and `GET
  <base>/api/v1/users` to require a 401/403 on the protected API. At most three
  candidate bases (the scanned path's directory and up to one parent
  directory, tried deepest first, then the origin root), at most four GETs
  per base, a 64 KiB cap on the landing and info bodies, 32 KiB on the index
  and 16 KiB on the control, and one shared 15-second deadline; no redirect,
  cookie, request body or state change; no environment property, logger, heap
  or thread dump, log file, scheduler or credential is read, and only the
  actuator link names and the build group/version are retained.
- **CVE-2026-157914 (Lucee Admin.cfc missing authentication):** sends one
  anonymous `GET <base>/ostorlab-<random>.cfm` at the scanned path's directory
  (`/app/ostorlab-<random>.cfm` for a target scanned at `/app/`) so Lucee's own
  missing-include page prints `Lucee <release> Error`. Only a 5.x release below
  5.4.4.22 or a 6.0 release below 6.0.1.1 is probed further; a 4.x, 6.1+ or
  7.x banner stops at the release gate. The confirmation is at most four
  anonymous POSTs, one per candidate base (ancestor directories of the scanned
  path from deepest to shallowest, capped at three, then the origin root), to
  `<candidate>/lucee/Admin.cfc?method=invoke&type=web`, carrying the read-only
  `getlocales` action. A vulnerable server
  dispatches the action before authentication and answers a 200 WDDX locale
  struct; a backported server that keeps an affected release string but adds
  the `connect` check answers an authentication error and is not reported. It
  creates no scheduled task, writes no file, executes no code,
  retains no administrative data — the locale list the `getlocales` response
  returns is discarded — and keeps only the release and the fact that the action
  was dispatched; the error-page body is capped at 64 KiB and the WDDX response
  at 8 KiB, all requests share a 15-second deadline, nothing is retried, no
  redirect is followed, and a deployment whose error page does not print the
  release is not attributed.
- **CVE-2026-102738 (NPMplus nginx alias off-by-slash traversal):** sends
  anonymous GETs only: `<base>/manifest.webmanifest` (or, when a reverse proxy
  hides it, `<base>/api`) attributes NPMplus from its own product markers, and
  one raw `GET <base>/images/gravatar../env.sha512sum` proves the shipped
  `location /images/gravatar` block, whose `alias /data/npmplus/gravatar/`
  carries the trailing slash the location lacks, resolves one directory up.
  Only the non-secret environment digest is read;
  three controls require it not to be served at its natural path, not from the
  cache directory and not from a random escaped name. No `keys.json`,
  `database.sqlite`, certificate, DNS credential or other secret is requested,
  and a fixed 2026-07-23-r1 anchored/auth location falls through to the SPA
  shell or answers 403/404 and is not reported. It sends at most six anonymous
  GETs per candidate base across at most three bases: the scanned path itself when it is a single segment, ends in `/`, or is a two-segment path without a file suffix, otherwise the scanned path with a trailing route segment or document filename dropped; then that base's parent directory; then the origin root, under one
  shared 20-second deadline, with a 16 KiB manifest cap and 8 KiB per other
  body, no retries and no redirect followed.
- **CVE-2026-157915 (Ikaros Subsonic API missing authentication):** sends
  anonymous GETs only: `GET <base>/` to attribute Ikaros from its default home
  page (`<title>Ikaros</title>` and `Ikaros default home page`), then
  `GET <base>/rest/ping.view?u=ostorlab-<hex>&p=ostorlab-<hex>&v=1.16.0&c=ostorlab-probe&f=json`
  and reports only a 200 `application/json` document whose
  `subsonic-response` names `type=ikaros` and answers `status=ok` to the
  locally generated username and password. A fixed 1.2.7 server answers
  `status=failed` with Subsonic error 40 and is not reported, and so are a
  non-JSON body, another `type`, a missing route and a non-Ikaros landing. At
  most three candidate bases (the scanned path's directory and up to one
  parent directory, tried deepest first, then the origin root), at most two
  GETs per base, a 64 KiB cap on the landing and 16 KiB on the ping, one
  shared 12-second deadline, no redirect, retry, cookie, request body or state
  change;
  no artist, album, song, cover art, media stream or playlist endpoint is
  requested, no real credential is sent, and only the product markers and the
  Subsonic type, status, version and serverVersion are retained; the ping is
  rejected unless the Subsonic `version` is a dotted-numeric value of two to
  four 1-9-digit components (32 characters at most), and a malformed or
  oversized `serverVersion` is recorded as `unknown`, so remote text cannot
  enter the report.
- **CVE-2026-156569 (Webmin PAM conversation login bypass):** sends at most
  two anonymous `GET <base>/` requests carrying the synthetic
  `Cookie: testing=1` header (one per candidate base) to attribute the
  `MiniServ` login page, then up to four form POSTs to
  `<base>/pam_login.cgi`: a control login for the synthetic
  nonexistent name `ostorlabprobe` with a wrong password, then the same flow
  with the whitespace-extended answer `ostorlabprobe 1 0 0`. It reports only
  when the control does not create a session and the whitespace-extended
  wrong-password login returns a same-origin `302` with a `Location` for the
  deployment root and a new `sid` cookie. It never uses a real account name,
  never follows the forged session, never reads an administration page, never
  runs a command and never changes configuration. On a positive it leaves the
  forged `sid` session open on the server (it is never followed or logged
  out), and both failed login attempts (the control and the injected wrong
  password) count toward Webmin's `blockhost_failures` lockout counter, so
  repeated scans can temporarily trip Webmin's host block list. All requests
  share a 20-second deadline, a 10-second per-request timeout and a 64 KiB body
  cap; no redirect is followed and nothing is retried.
- **CVE-2026-156189 (ComfyUI-Manager sharing-credential routes):** sends
  anonymous GETs only: `GET /manager/version`, then `GET
  /v2/manager/version` when the legacy path does not return a release document
  or its `asteroid-missing-*` control is not `404`; one random
  `asteroid-missing-*` 404 control per prefix that answers with an affected
  release; and then the credential routes for the matched prefix
  (`get_matrix_auth` and `youml/settings`, plus `get_openart_auth` and
  `get_comfyworkflows_auth` under `/manager/` on the legacy prefix). No
  credential route is requested until the release is attributed to an
  affected range. It reports only a 200 JSON document carrying a
  non-empty `password`, `openart_key` or `comfyworkflows_sharekey`, or a
  non-empty YouML settings object; the YouML `POST` route is never used and no
  field value is retained, logged or reported: the finding names the route and
  the field (or the YouML key names) only. Version reads are capped at 4 KiB,
  credential bodies at 64 KiB, all reads share a 30-second deadline renewed
  once for the credential reads when a cached attribution budget has already
  expired; no redirect is followed and nothing is retried.
- **CVE-2026-86036 (WeeChat relay plain-hash bypass):** sends at most three
  `GET /api/version` requests to the scanned relay port: a synthetic
  credential-free `hash:plain:` authorization, the same request without
  authorization, and a fixed wrong plain password. The `hash:plain:` request is
  the only one that can authenticate, and on a vulnerable relay it opens the
  short-lived relay client session that the response closes. Apart from that
  short-lived session, no request reads a buffer or message, runs a relay
  command, changes relay state, or logs or reports a secret. It reports only
  when the bypass
  request returns WeeChat's relay version document (`weechat_version`,
  `weechat_version_number`, `relay_api_version` and
  `relay_api_version_number`) with a version in the affected 4.3.0-4.9.3
  range, the anonymous request is refused with `401 Missing password`, and the
  wrong password is refused with `401 Invalid password`. All requests share a
  20-second deadline with a 10-second per-request timeout and a 64 KiB body
  cap; a reset or timeout is never retried. A relay with no password, a relay
  that disallows plain hashing, a TOTP-gated relay, a fixed 4.9.4 relay and a
  non-WeeChat HTTP look-alike are not reported.
- **CVE-2026-155382 (Tapflow relay static traversal):** the check makes at
  most three anonymous GETs: the landing `GET /` used for attribution (the
  `tapflow` title, the `id="root"` element and either the `og:description`
  link-preview marker or both the `/assets/index-*.js` and
  `/assets/vendor-react-*.js` bundle references), one raw
  `GET /../package.json` with the literal `..` on the wire, and one raw
  control `GET /../ostorlab-missing-package.json` with the literal `..` on the
  wire. All three share a 20-second probe
  deadline and a 64 KiB body cap; the check follows no redirect, sends no
  credential, cookie or body, and caches positives per target. Only the relay
  package's own non-sensitive `package.json` is read; the database, JWT
  secret, environment, configuration and every other private file are never
  requested. The missing-file control must not answer 200 with a JSON object;
  a deployment that serves a 200 JSON error document for a missing path is not
  reported.
- **CVE-2026-144471 (dcm4che StoreSCP UID path traversal):** attributes
  dcm4che from the `1.2.40.0.13` implementation class UID or the
  `dcm4che-<version>` implementation version name in the A-ASSOCIATE-AC, then
  sends one C-STORE whose Affected SOP Instance UID is
  `../ostorlab-probe-<random>`. It reports only when the SCP answers
  `Success` (0x0000); a fixed SCP answers `ProcessingFailure` (0x0110) and
  writes nothing. On a vulnerable SCP the probe leaves one small
  `ostorlab-probe-<random>` file next to the storage directory — that write is
  the proof — the random suffix prevents overwriting an existing file, the
  stored object is never read back, and the file is not deleted. A `--filepath`
  build that deliberately keeps the old naming is reported the same way.
  Called AE titles outside `DCM4CLI`, `DCM4CHEE`, `STORESCP`, `ORTHANC`,
  `DCM4CHE`, the host label and the full host are a documented limitation, and
  the nmap `-sV` fingerprint for this non-HTTP service is a recorded gap.
- **CVE-2026-156125 (Snipe-IT remote-user header):** after attributing
  `GET /login` via the `window.snipeit` bootstrap object and
  `/css/dist/all.css`, the probe sends one `GET /login` per documented header
  (`X-Remote-User`, `X-Auth-User`, `Remote-User`) and seeded username
  (`admin`, `snipe`), carries no body or credential, submits no form, follows
  no redirect and never logs, reports or persists the session cookie value (it
  replays the cookie only to the same origin in the landing-page confirmation
  GET). All requests share a 25-second deadline with a 10-second per-request
  timeout and a 64 KiB body cap; attribution tries the scanned deployment mount
  prefix first and the origin root second, and a run makes at most two
  attribution GETs, six login attempts and at most one landing-page
  confirmation GET per redirecting attempt (at most 14 requests total); a reset
  or timeout is never retried. On a vulnerable target the spoofed login opens
  an authenticated session (a server-side session entry) and Snipe-IT's
  `Login` listener writes a `login_attempts` row with `successful = 1`; the
  probe never logs that session out.
- **CVE-2026-155920 (llama.cpp ggml-rpc zero-stride tensor):** opens one
  anonymous TCP connection to a `tcp`-scheme asset's port (the
  `ggml-rpc-server` default is 50052; a bare `ip` or domain-name asset is
  prepared as `https`/443 and is not probed), performs the ggml-rpc `HELLO`
  handshake, and sends two `GET_ALLOC_SIZE` requests — one for a benign Q8_0
  tensor (`ne[0] = 32`, `nb[0] = 34`) and one with `nb[0] = 0`. Neither
  request carries tensor data, opens an authenticated session or sends
  `GRAPH_COMPUTE`; the check reports only when the control request returns a
  non-zero allocation size and the zero-stride request also receives an
  eight-byte allocation-size response.
- **CVE-2026-156015 (Wallos):** tries up to three candidate deployment bases (the scanned page's directory, the next shallower ancestor and the origin root). For each base it reads `login.php`, then `registration.php` if `login.php` is not a Wallos landing page, and only when that landing page carries the exact `Wallos - Subscription Tracker` title, the `Wallos` application-name, the versioned `styles/theme.css` asset and the `auth-brand-text` block requests `db/wallos.db` with `Range: bytes=0-63`. It sends at most nine anonymous GETs within a shared 15-second deadline, caps the landing body at 64 KiB and the database prefix at 64 bytes, follows no redirect, and sends no credential, cookie or state change. It retains only the 16-byte SQLite header and the declared size parsed from `Content-Range`/`Content-Length`; the schema and any stored value are never read.
- **CVE-2026-2635 (MLflow default credentials):** reads only the affected
  account's own metadata.
- **CVE-2026-76504 (Cisco Catalyst SD-WAN Manager):** submits a random
  synthetic login to the documented encoded login path to prove the bypass; it
  stores no token or cookie, reads only the session's own role document, and
  changes no configuration.
- **CVE-2026-151497 (AVideo):** replays the public `globalToken` the landing
  page already serves to every visitor against the product's own
  `verifyToken.json.php` endpoint, retains no token, and never calls the
  restreamer or control endpoints; the response is checked only for the
  verification fields it echoes back.
- **CVE-2026-154382 (Monibuca LogRotate):** sends anonymous GETs only; after
  attributing the landing page and list route and confirming a missing-name
  error, requests `/etc/hostname` through a twelve-segment `..%2F` traversal of
  the download route; reads no secret or configuration value and changes no
  state.
- **CVE-2026-155664 (Astron RPA scheduler):** sends two anonymous GETs (`/`
  and `/terminal/ping`), follows no redirect, caps each body at 64 KiB and
  shares a 16-second budget; sends no credential, body or cookie. The
  `/terminal/ping` read stops at the status keys, so on a terminal-mode host
  the screenshot value the handler returns is never parsed, retained or
  reported; the check keeps no task, project or log name, and does not start
  or stop a project or toggle terminal mode.
- **CVE-2026-155660 (Robusta runner):** sends two anonymous
  `POST /api/trigger` requests, one carrying an empty JSON object and one naming
  a random non-existent action, follows no redirect, caps each response body at
  64 KiB and shares a 16-second budget; sends no credential, cookie or real action
  name and runs no playbook action.
- **CVE-2026-73689 (ICTBroadcast response.php):** sends two anonymous
  `GET /response.php` requests, one benign and one carrying `SLEEP(3)` in
  `sid`. Each accepted delivery inserts one `spool_result` row through the same
  handler path a carrier delivery receipt uses — with the scanner's own `name`
  and `spool_id` (`1` for the baseline, `0` on a fixed host after the cast) —
  and the check extracts no rows, reads no files and changes no configuration.
- **CVE-2026-123728 Shiny for Python.** The check opens one anonymous same-origin
  WebSocket session and sends a single forged `datapath` value for the rendered
  file input; it uploads no file, opens no path itself, writes nothing to
  disk and names no existing file in the forged datapath. The forged value
  becomes that input's reactive value, so the application's own handlers for
  the input process it before the probe closes the session.
- **CVE-2026-152979 / CVE-2026-152951 (mcp-atlassian SSE):** opens at most two
  bounded SSE sessions per candidate URL — one exact-route session carrying the
  malformed Basic placeholder and one opened with the synthetic bearer — and
  sends at most three `initialize` requests per candidate URL — one on the exact
  route, one unauthenticated control POST on the exact route, one on a
  one-segment message sub-path — plus at most one `HEAD /sse` fallback check
  when the exact control is fallback-accepted, across at most two candidate URLs
  (`<scanned mount>/sse` and the origin `/sse`). The message-mount probe uses
  the synthetic bearer `ostorlab-mcp-sse-probe` (not a credential) purely to
  obtain a session id, and the bypass message is sent with no `Authorization`
  header. No `tools/list`, no `tools/call`, no Atlassian API call, and every
  session is closed immediately.
- **CVE-2026-152625 (Pangolin internal API):** sends at most five anonymous
  GETs per candidate base — up to two `/api/v1/idp` list reads plus up to three
  OIDC provider-detail reads — on the scanned origin and, when different,
  `http://<host>:3001`, within a 20-second deadline; checks only that
  `clientId` and `clientSecret` are non-empty, and never retains, logs or
  reports the values.
- **CVE-2026-155113 (lab-dash fallback JWT secret):** after attributing the
  landing `<title>Lab Dash</title>` and the anonymous `/api/config` layout
  envelope, sends one anonymous backup-status control plus two locally minted
  HS256 administrator tokens
  (`{"username":"ostorlab-detector","role":"admin"}`) — one signed with an
  unrelated secret, one with the published `@jZCgtn^qg8So*^^6A2M` literal — to
  the read-only `GET /api/config/backup/status`; it retains the two 401 error
  messages and the `lastBackupTime`/`nextBackupTime`/`backupExists` keys, reads
  no configuration value, follows no redirect and changes no state.
- **CVE-2026-32855 (IFM remoteUpload SSRF):** after attributing across at most
  seven candidate landing endpoints deepest-first — the scanned directory or
  script path, up to five parent directories, then the origin root — and
  reading the anonymous `getConfig` keys, sends one POST to `remoteUpload` only
  when `getConfig` reports `remoteupload` enabled, with a unique
  `ostorlab-ifm-ssrf-<random>.txt` name and a URL whose validated host is the
  fixed public literal `1.1.1.1` and whose decoded authority is loopback on
  HTTP targets or the scanned host on HTTPS targets. It reads the uploaded file
  back through `getContent` (or `download`) and requires the two i18n markers.
  Because the upload precedes the vulnerable/fixed read-back, the file is
  created on every attributed target that accepts the probe upload (a target
  whose `getConfig` reports `remoteupload` disabled is never uploaded to, and a
  session-bound 4.2.0 CSRF policy rejects the cookie-less upload; neither
  creates a file). In the same run, within the 25-second shared deadline and
  the 64 KiB body cap, it requests the file's deletion when budget remains; if
  the delete is refused or the deadline expires before it can be requested, one
  small `ostorlab-ifm-ssrf-<random>.txt` file can remain in the file-manager
  root. It contacts no other internal host and retains no application data.
- **CVE-2026-154269 (Drupal JSON:API):** sends anonymous same-origin GETs only
  — `/jsonapi`, up to three advertised `node--*` collections with
  `page[limit]=10`, and per collection a control filter, a fixed-state node
  filter and up to three ranked mismatched relationship filters — within a
  shared 30 s deadline and a 256 KiB body cap. It keeps no session, retains no
  credential, follows no redirect, reads no restricted content and changes no
  state.
- **CVE-2026-154827 (Monoscope `chart_data_shot`):** sends two anonymous
  `GET /chart_data_shot` requests carrying `SELECT <integer>` in `query_sql`
  with `data_type=float`, redirects disabled, a 30-second shared deadline and
  a 256 KiB body cap. The queries read no table, write no row and return no
  database content; the check needs each distinct constant in `data_float`
  with `rows_count` 1.
- **CVE-2026-155908 (Agenta default admin key):** after attributing the landing
  `<title>Agenta</title>` and `og:site_name` `Agenta` markers, spends at most
  seven anonymous same-origin GETs within a 20-second shared budget and a 64 KiB
  body cap: the landing document, then three probes against the nonexistent
  `/api/admin/ostorlab-agenta-auth-probe` — no credential, the unrelated control
  token `Access ostorlab-agenta-probe-not-the-auth-key`, and the published
  `Access replace-me` placeholder. When that path does not produce the
  401/401/404 differential, it repeats the same three probes on
  `/admin/ostorlab-agenta-auth-probe`. It requires 401, 401 and 404
  respectively, so the middleware accepted the placeholder and routing found no
  handler; it sends no cookie or body, follows no redirect, creates no account
  or key and changes no state.
- **CVE-2026-125632 (Samba svcctl heap disclosure):** attributes Samba when
  the anonymous `srvsvc` `NetrShareEnum` `IPC$` share remark starts with
  `IPC Service (` or the `NetrServerGetInfo` server comment contains `Samba`,
  then sends one anonymous `svcctl` `QueryServiceStatusEx` for the built-in
  `Spooler` service with an 8 KiB buffer on a fresh connection and reports only
  when the reply is longer than the 36-byte `SERVICE_STATUS_PROCESS` structure
  with at least one non-zero tail byte. When that banner is denied, unreadable
  or undecodable, it falls back to three anonymous `svcctl`
  `QueryServiceStatusEx` requests — one with a 64-byte buffer, then two with
  8,192-byte buffers — each opening a fresh `svcctl` transport within the
  15-second per-connection timeout, and reports only when the 64-byte reply is
  exactly 64 bytes with non-zero bytes past the 36-byte
  `SERVICE_STATUS_PROCESS` structure, and the two 8,192-byte replies carry
  non-zero tails that differ. This fallback is behavioural, not a Samba
  fingerprint: a non-Samba SMB server that exposes `svcctl` and returns
  differing non-zero tails would also be reported. It sends only empty
  anonymous SMB sessions (no username or password) and writes no data or
  configuration. It keeps only the reply length, `pcbBytesNeeded` and the
  count of non-zero trailing bytes; the leaked heap contents are never parsed,
  retained or reported. Reading past the allocation can crash `rpcd_classic`
  and drop the SMB sessions it serves, so a reset or timeout is inconclusive;
  a host whose `srvsvc` banner answers with neither marker receives no
  `svcctl` probe.
- **CVE-2026-150738 (Apache Jena Fuseki SHACL SERVICE):** sends anonymous
  metadata reads within a 20-second shared budget and a 64 KiB body cap and,
  per candidate dataset (at most three), at most one
  control POST; only when that control returns a `sh:ValidationReport` does it
  send `ASK {}` to each of that dataset's query-endpoint candidates until one
  returns a SPARQL boolean, then at most one probe shapes-graph POST to
  `shacl`. The `SERVICE` target is that same scanned query endpoint, so no
  internal, third-party or metadata host is contacted; it reads no dataset
  content, sends no credential or cookie, follows no redirect and changes no
  state. Any non-200 probe response, including a fixed 6.4.0 server's HTTP 400
  `SERVICE found in query`, is not reported.
- **CVE-2026-160120 (Xiu v1 management API):** sends three anonymous GETs — a
  16 KiB read of the usage document on `/`, a 256 KiB read of
  `/api/query_whole_streams`, and a 1 KiB missing-path control — under one
  shared 15-second deadline, with no redirect, retry, credential, cookie, body
  or state change. It reports only when the usage markers and the v1
  `ApiResponse` envelope (`error_code` integer 0, `desp`, `data`) are present
  and the control answers an observed 4xx; it retains only the number of listed
  streams and the control's observed HTTP status, never a stream name, and never
  calls `kick_off_client`, `start_relay_stream` or `stop_relay_stream`.
- **CVE-2026-160222 (Kotori HTTP export API):** tries the documented Kotori
  realms with one anonymous export GET each and attributes the route from its
  `Channel-Id`, `Target-Address-Scheme` and `Target-Expression` response
  headers. It sends at most 12 realm-candidate GETs plus one evaluating GET
  (13 anonymous GETs), one shared 20-second deadline, 8 KiB body caps, no
  redirect or retry, and no credential, body or state change. It then sends
  one `from` value that is a side-effect-free Python `datetime` constructor and
  reports only when `1999-01-02` appears in the server's own
  `Target-Expression`; the request carries only
  `__import__('datetime').datetime(2000-1,1,2)`, so the evaluated date never
  appears in the request text. A deployment whose realm is outside these 12
  documented names (`basic`, `mqttkit-1`, `mqttkit-2`, `composite-1`, `hiveeyes`,
  `luftdaten`, `weewx`, `sensorwan-influxdb`, `amazonas`, `testdrive`, `lst`,
  `h2m`) is not detected. The probe always requests `/api/<realm>/...` at the
  target origin root, so an export route mounted under a path prefix is not
  detected. It writes no file, reads no record and contacts no other host; a
  fixed server rejects the expression before the query.

- **CVE-2026-160086 (authentik nginx forward-auth path-normalization
  authentication bypass):** sends anonymous GETs only. A random, almost
  certainly nonexistent leaf `/ostorlab-<token>` must be redirected to a
  `Location` containing `/outpost.goauthentik.io/start`, and
  `/outpost.goauthentik.io/auth/nginx` must answer HTTP 200 with an
  `authentik_proxy_*` session `Set-Cookie`, which attributes the authentik
  nginx forward-auth outpost and excludes proxy-mode outposts. It then sends one control on the
  site root `/` and three probes that decode to the same random leaf
  (`/outpost.goauthentik.io%2f..%2fostorlab-<token>`,
  `/outpost.goauthentik.io/..%2fostorlab-<token>`,
  `/outpost.goauthentik.io%2F%2e%2e%2Fostorlab-<token>`); when that control is
  itself redirected to `/outpost.goauthentik.io/start`, it adds three
  root-ending variants such as `/outpost.goauthentik.io%2f..%2f` that decode
  to `/`; it reports only when a crafted request is answered by the protected
  upstream (2xx, a non-authentik 3xx, or a body-bearing 404/405/406/410,
  excluding a path-cleaning redirect to the probe's own normalized path and the
  outpost's `404 page not found` body) instead of the identity-provider
  redirect. At most nine requests per probe attempt: a conclusive result is
  cached per origin for the rest of the scan, while an inconclusive probe
  (network error, timeout or malformed response) is not cached, so a later
  asset on the same origin re-probes. One shared 15-second deadline, a 64 KiB
  body cap and no redirect or retry. It reads only one random leaf, the
  outpost's `/auth/nginx` attribution route and the site root `/`; it sends no
  credential, cookie, form submission or state change.
- **CVE-2026-160235 (Ycode builder API fail-open authentication bypass):**
  sends two anonymous GETs — `GET /ycode/api/supabase/config` (16 KiB cap) and
  one random `/ycode/api/ostorlab-<hex>` leaf (16 KiB cap) — under one shared
  15-second deadline, with no redirect, retry, credential, cookie, body or state
  change. It attributes Ycode from the config document's
  `{"data":{"url":...,"anonKey":...}}` shape plus the proxy's `x-pathname`
  header equal to the request path, and reports only when the random leaf is
  answered by the Next.js app's own 404 carrying an `x-pathname` header equal
  to that leaf path instead of
  `401 {"error":"Not authenticated"}` or
  `503 {"error":"Supabase is not configured"}`. It never calls
  `/ycode/api/api-keys`, `/ycode/api/mcp-tokens`, `/ycode/api/publish` or
  `/ycode/api/files/upload`, and the public publishable key the config route
  returns is not retained or reported.

- **CVE-2026-132068 (JetHost Total Care wp-config.php backup disclosure):**
  sends at most eight anonymous GETs per target. It tries up to four candidate
  bases — the scanned path's deployment prefixes, deepest first (for paths
  deeper than the cap, the full path plus the shallowest prefixes), then the
  origin root — where `<base>` is one candidate origin-plus-prefix URL, and
  reads `<base>/wp-json/`, accepting the first index that carries the `wp/v2`
  namespace, reports `home` as `<base>`, exposes a `/` route `self` link at
  `<base>/wp-json` and gives a same-origin `url` field for `<site>`, the
  WordPress core/siteurl base that serves `wp-content` (it differs from `<base>`
  on a "WordPress in its own directory" install). It then reads
  `<site>/wp-content/plugins/jethost-total-care/readme.txt`, which must open
  with the exact `JetHost Total Care – Security & Enhancements` plugin name on
  the first line (as a `=== ... ===` heading or the bare name) and carry a
  single `Stable tag:` header below 2.5.2 (any second `Stable tag:` line, or a
  `Version:` header that disagrees with it, rejects the readme). A random
  missing file in the plugin directory must also answer 404/410. Finally it requires
  `<site>/wp-config.php.bak.ostorlab-<hex>` to answer 404/410 and reads
  `<site>/wp-config.php.bak`; only HTTP 200 with a PHP document carrying at
  least four of `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `table_prefix`, `ABSPATH`
  and `AUTH_KEY` is reported. Caps are 2 MiB for the index, 256 KiB for the
  readme and 64 KiB for the backup. The index candidates, the readme and its
  missing-file control share one 20-second deadline with a 5-second per-request
  timeout; the missing-sibling control and the backup read share a second
  20-second deadline with a 5-second connect cap, so the worst case is about
  50 seconds.
  The body is discarded and no database name, user, password, key or salt is
  retained, returned or reported. It sends no credential, cookie or request
  body, follows no redirect and changes no state.

- **CVE-2026-160558 (OSHMI proxy.php local file read):** sends anonymous GETs
  only. Attribution reads `GET <base>/` for up to two bases: the scanned URL's
  single path segment when it has one (for example
  `http://10.20.30.40/oshmi/`), then the origin root (`http://10.20.30.40/`);
  each response is capped at 64 KiB. It accepts only a 200 page carrying both
  `<title>OSHMI</title>` and the `OSHMI - Open Substation HMI` description. Under the attributed base it tries
  `htdocs/proxy.php`, then `proxy.php`, sending at most three GETs per
  candidate: the triple-percent-encoded `file:///etc/os-release` read (8 KiB),
  the single-encoded deny-branch control and a random missing-file control,
  both of which must answer 200 with an empty body. All requests share one
  20-second deadline with a 5-second connect cap; no redirect, retry,
  credential, cookie, request body or state change, and no body content is
  retained. The only file requested is the non-sensitive `/etc/os-release`; no
  credential, configuration value, internal service or third-party host is
  contacted.

- **CVE-2026-160819 (XWiki Platform CreateWiki reflected HTML injection):** sends anonymous GETs only, where `<base>` is one candidate origin-plus-context URL: up to six discovery reads (one `GET <base>/rest` per candidate context across at most three contexts, then one `GET <base>/bin/view/Main/WebHome` per candidate context when REST attribution does not succeed) plus two CreateWiki reads for the discovered context (eight requests worst case), with 2 MiB page and 512 KiB metadata caps. It attributes XWiki Platform from `GET <base>/rest` (HTTP 200 JSON carrying a parseable XWiki release and a `/rest/wikis` link) or the product HTML markers on `Main/WebHome`; the release is recorded in the finding, not used as a gate. It then requests `GET <base>/bin/view/WikiManager/CreateWiki?step=cleanUp&wikiId=<value>` with the control value `XWIKI160819CONTROL<nonce>` and then with the non-executing `</strong><span data-ostorlab-canary="<nonce>">X</span>` payload. It requires HTTP 200, the CreateWiki POST form action and the echoed raw control value in the control page, and the literal canary tag in the probe page; the gate is locale-independent and the fixed build escapes the value. All requests share one 20-second deadline; no redirects, no CSRF token, no POST, no delete, no wiki creation, no script execution, no state written, and no body content is retained.
- **CVE-2026-160651 (sshpiper plugin password bypass):** requires the
  `SSH-2.0-SSHPiper` server banner (one cached read shared by `accept` and
  `check`), then sends two different random 24-character passwords over separate
  SSH connections for a bounded set of nine usernames (one random `svc<hex>`
  plus eight common names), at most two connections per username (18
  authentication connections); reports only when both authenticate. One shared
  45-second deadline that also clamps each attempt (6-second per-connection
  timeout when budget remains) and one-second pacing between usernames; worst
  case about 45 seconds plus one cached 5-second banner read (about 50 seconds).
  No credential, password retention, SSH channel or application state change;
  on a passthrough pipe each rejected password is forwarded upstream and can
  increment failed-login counters.
- **CVE-2026-160550 (Conquest DICOM Ladle path traversal):** sends anonymous
  GETs only. It reads the shipped `/app/luiz/index.html` viewer (64 KiB) and
  requires the exact `Conquest Dicom Sample App` title, the `conquest-demo`
  marker and a `Server: Ladle` header. Under that origin it requests a random
  missing sibling under `/app/luiz/` (8 KiB), which must answer the product's
  own 404 document, then reads the product's non-sensitive `readme.md`
  (64 KiB) from above the web root through
  `/app/luiz/../../../../readme.md` with the literal dot segments preserved.
  It reports only HTTP 200 with `Server: Ladle` and at least two shipped readme
  markers; the fixed 1.5.0h handler answers 403. All three requests share one
  15-second deadline; no redirect, retry, credential, cookie, request body or
  state change, and no body content is retained. It never requests `dicom.ini`,
  a credential, database, token or patient record.
- **CVE-2026-160567 (OpenCOOP unauthenticated MCP transport):** sends one
  anonymous `POST /mcp` JSON-RPC `initialize` with `Accept:
  text/event-stream` (64 KiB, one 12-second deadline, no redirect or retry) and
  reports only when the response is HTTP 200 with a JSON or `data:` record whose
  `result.serverInfo.name` is `opencoop`. It invokes no tool, reads or writes no
  workspace file, reads no configuration and mints no invite; OpenCOOP's
  stateless initialize branch issues no `Mcp-Session-Id`, so it allocates no
  server-side session, and it changes no other state. Loopback targets are
  skipped because the fixed server trusts loopback.
- **CVE-2026-160559 (OSHMI tagfind.php SQL injection):** sends anonymous GETs
  only. Attribution reads `GET <base>/` for up to two bases: the scanned URL's
  single path segment when it has one (for example
  `http://10.20.30.40/oshmi/`), then the origin root (`http://10.20.30.40/`);
  each response is capped at 64 KiB. It accepts only a 200 page carrying both
  `<title>OSHMI</title>` and the `OSHMI - Open Substation HMI` description. Under the attributed base it tries
  `htdocs/tagfind.php`, then `tagfind.php`, sending at most three GETs per
  candidate: the tab-separated true (`1=1`) predicate, the tab-separated false
  (`1=2`) predicate and a random no-match control (six tagfind GETs total). It
  reports only when the true predicate returns an autocomplete `<select>` with
  at least two tag `<option value=...>` entries and the false predicate and
  control return the empty page (HTTP 200 without a select/option). All
  requests share one 20-second deadline with 64 KiB caps; no redirect, retry,
  credential, cookie, request body or state change, and no database value is
  parsed or retained.
- **CVE-2026-160697 (LeedRSS Leed unauthenticated plugin installation):** sends anonymous GETs only, at most two per candidate base across at most three bases (the scanned mount, its parent, and the origin root), at most six GETs in total. It reads the shipped landing (64 KiB) and requires the exact `Agrégateur de flux RSS Leed` description metadata together with the `L<i>eed</i>` logo block, then requests `action.php?action=installPlugin` (8 KiB) with `X-Requested-With: XMLHttpRequest` and `Accept: application/json`, and no `zip`/`name` value. The vulnerable handler answers with its `Pas d'url renseignée.` log; 1.16.1+ answers `YOU_MUST_BE_CONNECTED_ACTION`. All requests share one 15-second deadline; no redirect, retry, credential, cookie, request body, archive download, plugin installation or code execution, and no body content is retained.
- **CVE-2026-160657 (Papercut SMTP unauthenticated rules API):** sends anonymous GETs only, at most three per candidate base across at most three bases (the scanned path or its directory when the path names a document, then its parent directory, and the origin root; nine GETs total). It reads `GET <base>/api/settings` (64 KiB) and requires the Papercut settings shape without the 8.1.1 `invokeProcessRuleEnabled` gate field (`smtpIP` string, `smtpPort` integer, `mcpEnabled` boolean, `availableIPs` list of strings), then requires `GET <base>/api/rules` to answer 200 with a JSON content type and a JSON array (an array cut off by the 64 KiB cap still confirms) and the landing (16 KiB) to carry `<title>Papercut SMTP</title>`. The affected 8.0.0-8.1.0 rules route accepts an unauthenticated `PUT /api/rules` that stores an Invoke Process rule, but this check sends no `PUT`, stores no rule, sends no SMTP message and starts no process, so it reports potential exposure with exploitability unconfirmed. A 7.x `Papercut` landing, a fixed 8.1.1 settings document, a post-8.1.1 build that sets `EnableInvokeProcessRule=true`, a non-Papercut settings shape, a missing rules route, and a reverse proxy that hides `/api/settings` or `/api/rules` are not reported. All requests share one 20-second deadline; no redirect, retry, credential, cookie, request body or state change, and no rule or settings content is retained.
- **CVE-2026-55815 (MinIO unauthenticated site-replication devnull endpoint):** sends at most two anonymous `GET <base>/minio/health/live` reads (8 KiB each; the first segment of the scanned path, then the origin root), requiring HTTP 200, a `Server` value naming MinIO and MinIO's request-id headers. Under the attributed base it sends one empty `POST /minio/admin/v3/site-replication/devnull` (8 KiB) and, only when that answers 204 with MinIO request-id headers, one empty `POST` to a random sibling administrative path under the same prefix that must answer a 4xx error — at most four requests in total. It never calls `netperf`, contacts no replication peer, sends no body larger than zero bytes and no credential or cookie, reads no object or configuration value and changes no state; it confirms the unauthenticated administrative endpoint exposure, not resource exhaustion. All requests share one 15-second deadline with an 8 KiB response cap and no redirects or retries.
- **CVE-2026-160854 (GoBackup unauthenticated web API directory traversal):** sends anonymous `GET` requests only: one `GET <base>/status` per candidate base (at most two bases: the first segment of the scanned path, then the origin root), one `GET <base>/api/config`, one base `GET <base>/api/list` per model (at most three models) plus up to eight `../`-depth `GET <base>/api/list` reads per model (at most 24), and one random-sibling control `GET` — at most 31 requests under one 20-second deadline with 4-16 KiB caps and no redirects or retries. It requires GoBackup's exact status document, an anonymously served model list, and an `/api/list` response carrying the host's `/etc` file names, with at least one name the base listing does not already carry, while the random control parent does not. It reads file names rather than file contents or credentials and changes no state; it confirms the unauthenticated directory traversal, not the S3 presigned-URL object read.
- **CVE-2026-160959 (TranslateBooksWithLLMs unauthenticated model-probe SSRF with response reflection):** sends anonymous `GET` reads for attribution — one `GET <base>/api/health` per candidate base (at most three bases: the scanned mount and its ancestors, ending at the origin root), then the public landing `GET <base>/` for the first base whose health attributes the product — then one `POST <base>/api/models` per self-endpoint (at most three: `http://127.0.0.1:<scanned-port>`, `http://localhost:<scanned-port>` and `http://127.0.0.1:5000`) carrying the same-origin `window.__API_TOKEN__` read from the landing and a synthetic API key. It stops at the first base whose health attributes the product, so the ceiling is at most seven requests. It requires HTTP 200 with the product's exact health document (`status` `ok`, `message` `Translation API is running`, `translate_module` `loaded`, `txt`/`epub`/`srt` formats) and a release below 1.8.3, then HTTP 200 on `GET <base>/` with the exact `Translate Books with LLMs` title and the `TBL-Logo-alpha.png` asset, and an `openai_error` whose `error` starts with `HTTP 401 from <inner-url>` and carries the product's own inner `missing_or_invalid_token`/`Unauthorized` body. The inner request is the target's own loopback `/api/` route; the reflected body is its own auth-gate document, so no third-party service, file, stored credential or record is read and no state changes. It confirms the SSRF and response reflection in the body-echo branch present through 1.8.1; the 1.8.2 residual relay paths are a recorded gap. All requests share one 20-second deadline with 8-64 KiB caps and no redirects or retries.
- **CVE-2026-160790 (MikoPBX unauthenticated CDR playback path traversal):** sends anonymous `GET` requests only: one `GET <base>/pbxcore/api/system/ping` per candidate base (at most three bases: the scanned path, its immediate parent directory, then the origin root), one crafted `GET <base>/pbxcore/api/cdr/v2/playback?view=...` that resolves to `/etc/os-release` after the shipped `string.gsub` removes the document root, and one random non-existent traversal-target control `GET` — at most five requests under one 20-second deadline with 2 KiB ping and 8 KiB playback caps and no redirects or retries. It requires the exact `PONG` health document and at least two line-anchored OS release markers (`PRETTY_NAME=`, `ID=`, `VERSION_ID=`), while the random control does not return them. A control that redirects, times out or fails transport is inconclusive and emits nothing; a connection close on the crafted view against the fixed release (nginx `444`) or a 4xx refusal such as `403` is a clean negative. Every other timeout, reset, redirect or truncated body on the crafted view is inconclusive. It never requests `mikopbx.db`, `/etc/passwd`, a credential or a recording, does not retain the file body, and changes no state; it confirms the unauthenticated file read, not disclosure of any specific secret.
- **CVE-2026-161211 (Nu Html Checker request-supplied Schematron):** sends anonymous `GET` requests only: one landing read per candidate base (at most three bases: the scanned path, its immediate parent directory and the origin root), requiring HTTP 200 with a `<title>` containing `Nu Html Checker` and an element carrying `id="title"`; then, under the attributed base, one inert and one probing `GET <base>/?out=json&doc=<doc-data-uri>&schema=<schema-data-uri>&laxtype=yes&parser=xml`, where `doc` is a `data:` URI holding the tiny XML document the rule context matches (such as `<root><a>1</a></root>`) and `schema` is a `data:` URI holding the ASCC Schematron schema — at most five requests under one 20-second deadline with 64 KiB response caps, no redirects, retries, credentials, cookies, request bodies or state changes. Both `schema` values wrap the condition in `if (unparsed-text-available('file:///etc/passwd')) then ... else false()`, with a marker absent from `/etc/passwd` as the control and `root:` as the probe. It reports only when neither request carries a non-document schema error, the control produces no report, and the probe produces its random report canary; a fixed 26.12.22 checker answers `Only built-in schemas are supported.` and a reflecting/catch-all control is rejected. The probe makes the checker's schema engine evaluate `/etc/passwd` and the response carries only a random canary — no file content is transferred; it confirms local file read, not command execution.
- **CVE-2026-161356 (DRYTRIX TimeTracker SAML empty-password administrator login):** sends at most six anonymous requests under one 20-second budget (up to three `GET <base>/api/v1/info` probes, one `GET <base>/login`, two form POSTs; the connect phase is capped at 5 s, so the worst case is about 25 s). It reads `GET <base>/api/v1/info` (512 KiB) and `GET <base>/login` (1 MiB), caps each form POST response at 32 KiB, and requires TimeTracker's API document (`api_version` `v1`, `documentation_url` `/api/docs`, and either at least three of `time_entry_approvals`, `saved_filters`, `time_entry_templates`, `budget_alerts`, `per_diems` under `endpoints` or at least two of `time_approvals`, `project_templates`, `saved_filters`, `weekly_goals`, `time_entry_templates` under `enabled_modules`); a display-safe `app_version` is recorded but its value is never a gate. A 200 login page with the `timetracker-logo-*` asset, the `Sign in with SSO (SAML)` link and no `name="password"` field is the SAML-only page; a 301/302/303/307/308 redirect to `<base>/auth/saml/login` is the fixed redirect. On the SAML-only page it extracts the CSRF token and session cookie and sends a random-username control POST first and the default `admin` empty-password POST second. It reports only when `admin` answers a redirect whose path is outside `/login/` and does not end in `/login`, `/auth/saml/login` or `/setup` with a non-empty `remember_token` session cookie and the control does not, which rejects catch-all logins, local-password deployments, the fixed redirect, a `/setup` bootstrap redirect and a login response that only clears `remember_token` (`Set-Cookie: remember_token=`). It changes no data beyond the session that proves the bypass, leaves that administrator session open on the target until TimeTracker expires it, and reads no application data; a 2FA-protected admin redirects to `/login/2fa`, which the check rejects whatever cookie it sets.
- **CVE-2026-161347 (Unmark user_token SQL injection):** sends anonymous `GET` requests only: one landing read per candidate base (at most three bases: the scanned path, or its directory when the path names a document, then its immediate parent directory, then the origin root) that requires HTTP 200 with `<title>Unmark - The to do app for bookmarks.</title>`; then, under the attributed base, one `GET <base>/marks?user_token=%27%20OR%20%271%27%3D%271` (the quote-balanced `' OR '1'='1` payload) and one `GET <base>/marks?user_token=ostorlab-unmark-<nonce>` control — at most five requests under one 20-second deadline with 32 KiB caps and no redirects. It requires the payload to answer 200 with Unmark's authenticated marks JSON (`"marks"` and `"lookup_type"`) and the random control to be rejected with the product's `/json/auth/error` redirect (or 401/403). Only the response shape is examined; no bookmark content, credential, cookie or request body is sent or retained, and no state changes. It confirms the unauthenticated SQL injection and anonymous data read, not account takeover through a reset token. The landing's `/assets/css/unmark.css?v=` asset query records the advertised release when present, but the verdict is behavioural, so a fixed 2026.2 build is a clean negative.
- **CVE-2026-162301 (TubeHaus public-mode handler authorization bypass):** sends anonymous `GET` requests only. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) it reads `GET <base>/api/p/health` (16 KiB) and requires TubeHaus's health shape (`ok` true, `public` true, a non-empty `version`, boolean `warp_proxy`/`warp_rotate`/`keep_on_server`/`app_sign_in`, an integer `warp_rotations_30min`, a `live_caption_engines` array and a boolean `setup`); a private instance (`public` false) is not reported. Under the attributed base it requires the canonical gate `GET <base>/api/p/yt/dl?job=ostorlab-<nonce>` (4 KiB) to answer HTTP 403 with the exact `Not available on public instances` refusal, then reads `GET <base>/api/p/x/yt/dl?job=ostorlab-<nonce>` (8 KiB) and reports only when it answers HTTP 200 with the download handler's own `{"status":"error","err":"No such job ..."}` document. At most five anonymous GETs under one 15-second shared deadline (the connect phase is capped at 5 s, so the worst case is about 20 s); no redirect, retry, credential, cookie, request body or state change, and the random job id means no library item, file or recording is read or retained; a fixed 3.1.0 build, a private instance, a canonical gate that does not refuse and a catch-all that serves the status document everywhere are not reported.
- **CVE-2026-162150 (Vigil assets path traversal):** sends anonymous `GET` requests only. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root) it reads `GET <base>/` (64 KiB) and requires the shipped status-page footer — the `powered by` text, the `https://github.com/valeriansaliou/vigil` link and a `/assets/stylesheets/` reference (the title is operator-configurable and is not used); the release in the asset query (`?v=1.29.1`) is recorded but is not a gate. It then requires a random plain asset `GET <base>/assets/stylesheets/ostorlab-<nonce>.css` to answer 404/403/410, and reads `GET <base>/assets/stylesheets/..%2f…%2fetc%2fos-release` with the encoded separators preserved on the wire: HTTP 200 with at least two line-anchored OS release markers (`PRETTY_NAME=`, `ID=`, `VERSION_ID=`). The `assets/javascripts` route is a fallback; a fixed 1.29.2 build answers 404. A random non-existent traversal target must not return the markers, and a redirect, timeout or transport error on that control withholds the finding. At most fifteen requests across three bases under one 20-second deadline with a 64 KiB landing cap and 8 KiB file caps; no redirect, retry, credential, cookie, request body or state change, and it never requests the Vigil configuration, a session file or any other product data and retains no body.
- **CVE-2020-15175 (GLPI pluginimage.send.php path traversal):** sends anonymous `GET` requests only. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root; a document suffix is dropped to its directory, and a path with more than two segments and no document suffix or trailing slash drops its last segment) it reads `<base>/status.php` with `Accept: application/json` and requires the GLPI status document (`glpi.status` plus a `db` object), or reads `GET <base>/index.php` (GLPI's login page) and requires the `GLPI - Authentication` title with the `glpi:csrf_token` meta tag or the 9.5 login form action ending `/front/login.php` with the GLPI logo or lost-password link. Under the attributed base it sends one `GET <base>/front/pluginimage.send.php?plugin=..&name=.htaccess` and reports only when the 200 body carries the access-control rules shipped in GLPI's `files/.htaccess`. The `..` value is its own basename, so the pre-9.5.2 script reads one directory above `files/_plugins`; the same path with `clean` is passed to `unlink()`. The check never sends `clean`, a credential or cookie, follows no redirect, retains no body and changes no state; it confirms the traversal that enables the deletion, not that the deployment was exploited. At most nine requests under one 20-second deadline with a 32 KiB body cap.
- **CVE-2026-160795 (SOGo / SOPE WebServerResources path traversal):** sends anonymous `GET` requests only. For each candidate base from the shared deployment-prefix walk (at most three ancestor bases, deepest first and always ending at the origin root) plus the conventional `/SOGo` mount, it reads `GET <base>/` (64 KiB) and requires an HTTP 200 SOGo landing: the shipped `<meta name="description" content="SOGo Web Interface">` marker in either attribute order, `<meta name="author" content="Inverse inc.">` and a `*.woa/WebServerResources/` asset reference. Under each attributed base it derives up to two distinct resource roots from the landing's own `*.woa/WebServerResources/` links; for each root it sends a random missing plain resource request that must answer 403/404/410 (a catch-all 200 is rejected), then one literal-backslash traversal request (`..\` components ending in `etc\os-release`) that must answer HTTP 200 with at least two line-anchored `os-release` markers (`PRETTY_NAME=`, `ID=`, `VERSION_ID=`). At most four landing reads (three ancestor bases plus the `/SOGo` mount), then one control and one traversal request for each of the at most two `*.woa/WebServerResources/` roots an attributed landing advertises — twenty anonymous GETs in the worst case — under one 20-second deadline with 64 KiB caps; no redirect, retry, credential, cookie, request body or state change, and the response body is discarded after the marker check.

- **CVE-2026-65691 (Microweber unauthenticated /api class-method dispatcher):** sends anonymous `GET` requests only. For each candidate base from the shared deployment-prefix walk (at most three, deepest first and always ending at the origin root; a document suffix is dropped to its directory, and a path with more than two segments and no document suffix or trailing slash drops its last segment) it reads `<base>/` (64 KiB) and requires an HTTP 200 Microweber landing: the `generator` meta tag with content `Microweber` (either attribute order); the shipped powered-by footer carrying a `microweber.com` link and the product name outside that link; or any core asset marker (`userfiles/modules/microweber/`, `apijs_combined?mwv=`, or a versioned `userfiles/cache/livewire/<release>/livewire.js` / `userfiles/cache/livewire/<release>/livewire/livewire.js`) on a page that names `microweber`. Under each attributed base it sends one `GET <base>/api/MicroweberPackages/Option/OptionManager/get_groups` with `Accept: application/json` and one missing-method control on the same class — at most nine anonymous GETs in total (three landing reads plus one probe and one control per attributed base) — and reports only when the first answers HTTP 200 `application/json` with a 1-64 element array of option-group names each fully matching `[A-Za-z0-9._-]{1,64}` and a case-insensitive `website` entry, and the control is not served the same document. `OptionManager` is loaded during the request bootstrap and `get_groups()` is not registered with `api_expose()`, so the 2.0.21 `isClassApiCallExposed()` check answers 403 with `The api function is not defined in the allowed functions list`; before it, the `/api/{all}` dispatcher called methods of any already-loaded class anonymously. The landing's `mwv=` or versioned livewire path records the advertised release but is never a gate. All requests share one 20-second deadline with 64 KiB body caps; no redirect, retry, credential, cookie, request body or state change, and no setting value or user record is read or retained; the only database-backed content examined is the option-group name list the gate matches.

| Coverage | Count |
| --- | ---: |
| CVEs checked automatically during an `oxo` scan | 886 |
| Additional CVEs assessed from owner-supplied inventory | 85 |
| **Unique CVEs covered** | **971** |
| Ruby GHSA assessments (CVE assignment pending) | 3 |
| Non-CVE exposure checks | 7 |

_Coverage snapshot: 2 January 2027._

The yearly lists below contain 971 distinct CVE IDs. Of the 96 CVEs listed for
inventory assessment, 11 also have remote checks; the yearly table counts those
11 in its Remote column, leaving 85 inventory-only CVEs. Separate CVE IDs for
the same flaw are counted separately.

A finding means the observed evidence matches a known-vulnerable condition. A
clean scan does not prove a target is patched: backports, hotfixes,
configuration and authenticated-only checks can require local verification.

## What it detects

- **Remote checks (886 CVEs).** Version, banner, metadata and behaviour checks
  for exposed services: web applications, VPNs, firewalls, mail servers,
  databases, network appliances and developer tools.
- **Offline inventory assessments (96 CVEs, 85 inventory-only and 11 also covered remotely).**
  `python -m agent.utils.inventory` assesses normalized evidence supplied by the
  owner, including runtime configuration that remote metadata cannot establish.
  It makes no network requests. Overlapping CVEs are counted once in the unique total.
- **Ruby GHSA inventory assessments (3).** Native CRuby/Onigmo regexp bugs
  have separate advisory identities while upstream CVE assignment is pending.
  These do not change the CVE totals above.
- **Non-CVE exposure checks (7).** Unauthenticated ADB, the Docker Registry API
  and the Jetpack contact-form data exposure, plus:
  - Cacti 4HTTP2SHELL guest-profile stored SQL injection (GHSA-5x85-g4vc-gq53;
    fixed by Cacti's `8910e2a` maintenance patch, shipping in 1.2.32)
  - Apereo CAS 7.3.x theme-header SpEL exposure (no CVE; underlying Thymeleaf
    CVE-2026-41901, fixed in CAS 7.3.8.3)
  - MapServer OGC API Features feature-id SQL injection (GHSA-4jrx-3wx7-6pm4;
    fixed in 8.6.7)
  - Adminer through 6.3.3 PDO PostgreSQL database-name NUL truncation
    (GHSA-ppcf-545x-q33p; fixed in 6.3.4)

The eleven CVEs covered by both modes are:

- Log4Shell (CVE-2021-44228)
- Spring4Shell (CVE-2022-22965)
- Text4Shell (CVE-2022-42889)
- PHP2Shell (CVE-2026-109618 and CVE-2026-109619)
- React2Shell (CVE-2025-55182)
- Brotli/Node2Shell (CVE-2026-111497)
- Java4Shell (CVE-2026-114938)
- PHP Core (CVE-2026-115560)
- GreaterWMS (CVE-2026-130867)
- Oracle24Shell (CVE-2026-127507)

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

The table lists **971 unique CVEs**, including 886 with remote checks and 85
with inventory assessments only. `Remote` runs during an `oxo` scan; `Offline inventory`
runs through `python -m agent.utils.inventory`. `Remote + inventory` and
`Remote SBOM / offline inventory` support both modes. Remote SBOM checks
require the exposed Actuator `/actuator/sbom/application` endpoint.

| Year | Remote | Inventory only | Total |
| --- | ---: | ---: | ---: |
| 2026 | 587 | 63 | 650 |
| 2025 | 97 | 11 | 108 |
| 2024 | 101 | 4 | 105 |
| 2023 | 32 | 2 | 34 |
| 2022 | 12 | 2 | 14 |
| 2021 | 13 | 1 | 14 |
| 2020 | 5 | 1 | 6 |
| 2019 | 9 | 1 | 10 |
| 2018 | 11 | 0 | 11 |
| 2017 | 6 | 0 | 6 |
| 2016 | 3 | 0 | 3 |
| 2015 | 2 | 0 | 2 |
| 2014 | 5 | 0 | 5 |
| 2012 | 1 | 0 | 1 |
| 2010 | 2 | 0 | 2 |
| **Total** | **886** | **85** | **971** |

<details><summary><b>2026 — 650 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2026-163975](agent/exploits/cve_2026_163975.py) | [OpenLearnX wallet-login signature verification bypass](docs/cve-2026-163975.md) | Remote |
| [CVE-2026-163961](agent/exploits/cve_2026_163961.py) | [TrailSnap unauthenticated task API access](docs/cve-2026-163961.md) | Remote |
| [CVE-2026-163974](agent/exploits/cve_2026_163974.py) | [Data-Analysis-Agent unauthenticated proxy-image server-side request forgery](docs/cve-2026-163974.md) | Remote |
| [CVE-2026-163955](agent/exploits/cve_2026_163955.py) | [Sozoro Bridge unauthenticated gallery listing](docs/cve-2026-163955.md) | Remote |
| [CVE-2026-156503](agent/exploits/cve_2026_156503.py) | [TranslatePress unauthenticated SQL comment injection in trp-ajax.php](docs/cve-2026-156503.md) | Remote |
| [CVE-2026-163973](agent/exploits/cve_2026_163973.py) | [Data-Analysis-Agent unauthenticated MCP server registration](docs/cve-2026-163973.md) | Remote |
| [CVE-2026-163906](agent/exploits/cve_2026_163906.py) | [NocoBase plugin-static path traversal](docs/cve-2026-163906.md) | Remote |
| [CVE-2026-163495](agent/exploits/cve_2026_163495.py) | [ComfyUI-Login static-file-suffix authentication bypass](docs/cve-2026-163495.md) | Remote |
| [CVE-2026-106610](agent/exploits/cve_2026_106610.py) | [miniOrange OTP Verification WordPress plugin passwordless login OTP phone destination spoofing](docs/cve-2026-106610.md) | Remote |
| [CVE-2026-100743](agent/exploits/cve_2026_106610.py) | [miniOrange OTP Verification WordPress plugin passwordless login OTP phone destination spoofing](docs/cve-2026-106610.md) | Remote |
| [CVE-2026-163931](agent/exploits/cloudcmd_editors.py) | [edward static path traversal in staticFn()](docs/cloudcmd-editor-traversal.md) | Remote |
| [CVE-2026-163932](agent/exploits/cloudcmd_editors.py) | [dword static path traversal in staticFn()](docs/cloudcmd-editor-traversal.md) | Remote |
| [CVE-2026-163933](agent/exploits/cloudcmd_editors.py) | [deepword static path traversal in staticFn()](docs/cloudcmd-editor-traversal.md) | Remote |
| [CVE-2026-163934](agent/exploits/cloudcmd_editors.py) | [qword static path traversal in staticFn()](docs/cloudcmd-editor-traversal.md) | Remote |
| [CVE-2026-163740](agent/exploits/cve_2026_163740.py) | [Dolibarr ERP CRM LDAP empty-password authentication bypass](docs/cve-2026-163740.md) | Remote |
| [CVE-2026-163630](agent/exploits/cve_2026_163630.py) | [ImageMagick WebGUI authentication bypass via published default JWT secret](docs/cve-2026-163630.md) | Remote |
| [CVE-2026-19490](agent/exploits/cve_2026_19490.py) | [Citrix NetScaler ADC/Gateway SAML nFactor authentication bypass](docs/cve-2026-19490.md) | Remote |
| [CVE-2026-163463](agent/exploits/cve_2026_163463.py) | [Librarr unauthenticated OPDS library listing and book download](docs/cve-2026-163463.md) | Remote |
| [CVE-2026-162407](agent/exploits/cve_2026_162407.py) | [Xnote unauthenticated code-preview arbitrary file read](docs/cve-2026-162407.md) | Remote |
| [CVE-2026-81735](agent/exploits/cve_2026_81735.py) | [ByteDance UI-TARS MCP HTTP servers unauthenticated command execution and file tools](docs/cve-2026-81735.md) | Remote |
| [CVE-2026-162000](agent/exploits/cve_2026_162000.py) | [upload-server-1 unauthenticated log-watcher and command-executor APIs](docs/cve-2026-162000.md) | Remote |
| [CVE-2026-162563](agent/exploits/cve_2026_162563.py) | [XWiki Platform ActionFilter unauthenticated WEB-INF path traversal](docs/cve-2026-162563.md) | Remote |
| [CVE-2026-15978](agent/exploits/cve_2026_15977_15978.py) | [SGLang unauthenticated weight-management endpoints](docs/cve-2026-15977-15978.md) | Remote |
| [CVE-2026-15977](agent/exploits/cve_2026_15977_15978.py) | [SGLang /server_info credential disclosure](docs/cve-2026-15977-15978.md) | Remote |
| [CVE-2026-162879](agent/exploits/cve_2026_162879.py) | [Magic unauthenticated OpenAI download file read](docs/cve-2026-162879.md) | Remote |
| [CVE-2026-162432](agent/exploits/cve_2026_162432.py) | [Project Nessie anonymous-path dot-segment authentication bypass](docs/cve-2026-162432.md) | Remote |
| [CVE-2026-162586](agent/exploits/cve_2026_162586.py) | [Pika agent install-script command injection](docs/cve-2026-162586.md) | Remote |
| [CVE-2026-162577](agent/exploits/cve_2026_162577.py) | [Youtube-dl-REST unauthenticated OS command injection in the subtitle locale](docs/cve-2026-162577.md) | Remote |
| [CVE-2026-162301](agent/exploits/cve_2026_162301.py) | [TubeHaus public-mode handler authorization bypass](docs/cve-2026-162301.md) | Remote |
| [CVE-2026-162435](agent/exploits/cve_2026_162435.py) | [Pangolin path-based access-rule bypass through semicolon path parameters](docs/cve-2026-162435.md) | Remote |
| [CVE-2026-160795](agent/exploits/cve_2026_160795.py) | [SOGo / SOPE WebServerResources unauthenticated path traversal](docs/cve-2026-160795.md) | Remote |
| [CVE-2026-162150](agent/exploits/cve_2026_162150.py) | [Vigil unauthenticated path traversal in the assets routes](docs/cve-2026-162150.md) | Remote |
| [CVE-2026-65691](agent/exploits/cve_2026_65691.py) | [Microweber unauthenticated arbitrary class method invocation through the /api dispatcher](docs/cve-2026-65691.md) | Remote |
| [CVE-2026-161211](agent/exploits/cve_2026_161211.py) | [Nu Html Checker request-supplied Schematron schema local file read](docs/cve-2026-161211.md) | Remote |
| [CVE-2026-161356](agent/exploits/cve_2026_161356.py) | [DRYTRIX TimeTracker SAML empty-password administrator login](docs/cve-2026-161356.md) | Remote |
| [CVE-2026-161347](agent/exploits/cve_2026_161347.py) | [Unmark unauthenticated SQL injection in the user_token lookup](docs/cve-2026-161347.md) | Remote |
| [CVE-2026-160819](agent/exploits/cve_2026_160819.py) | [XWiki Platform unauthenticated reflected HTML injection in WikiManager.CreateWiki](docs/cve-2026-160819.md) | Remote |
| [CVE-2026-160854](agent/exploits/cve_2026_160854.py) | [GoBackup unauthenticated web API directory traversal](docs/cve-2026-160854.md) | Remote |
| [CVE-2026-160959](agent/exploits/cve_2026_160959.py) | [TranslateBooksWithLLMs unauthenticated model-probe SSRF with response reflection (partial: 1.8.1 body reflection; 1.8.2 residual paths are a gap)](docs/cve-2026-160959.md) | Remote |
| [CVE-2026-160790](agent/exploits/cve_2026_160790.py) | [MikoPBX unauthenticated CDR playback path traversal](docs/cve-2026-160790.md) | Remote |
| [CVE-2026-55815](agent/exploits/cve_2026_55815.py) | [MinIO unauthenticated site-replication devnull endpoint](docs/cve-2026-55815.md) | Remote |
| [CVE-2026-160697](agent/exploits/cve_2026_160697.py) | [LeedRSS Leed unauthenticated plugin installation](docs/cve-2026-160697.md) | Remote |
| [CVE-2026-160657](agent/exploits/cve_2026_160657.py) | [Papercut SMTP pre-8.1.1 unauthenticated rules API exposure](docs/cve-2026-160657.md) | Remote |
| [CVE-2026-160567](agent/exploits/cve_2026_160567.py) | [OpenCOOP unauthenticated MCP transport](docs/cve-2026-160567.md) | Remote |
| [CVE-2026-160651](agent/exploits/cve_2026_160651.py) | [sshpiper plugin-managed credential password authentication bypass](docs/cve-2026-160651.md) | Remote |
| [CVE-2026-160550](agent/exploits/cve_2026_160550.py) | [Conquest DICOM Ladle unauthenticated path traversal](docs/cve-2026-160550.md) | Remote |
| [CVE-2026-160559](agent/exploits/cve_2026_160559.py) | [OSHMI tagfind.php unauthenticated boolean SQL injection](docs/cve-2026-160559.md) | Remote |
| [CVE-2026-160558](agent/exploits/cve_2026_160558.py) | [OSHMI proxy.php unauthenticated local file read](docs/cve-2026-160558.md) | Remote |
| [CVE-2026-139968](agent/exploits/cve_2026_139968.py) | [Movable Type Listing Framework/Data API release exposure (CVE-2026-139968, -154040, -150519)](docs/cve-2026-139968.md) | Remote |
| [CVE-2026-154040](agent/exploits/cve_2026_139968.py) | [Movable Type content-field Listing Framework SQL injection release exposure](docs/cve-2026-139968.md) | Remote |
| [CVE-2026-150519](agent/exploits/cve_2026_139968.py) | [Movable Type Data API password-reset email string injection release exposure](docs/cve-2026-139968.md) | Remote |
| [CVE-2026-160445](agent/exploits/cve_2026_160445.py) | [Mouthful OAuth-only password-login authentication bypass](docs/cve-2026-160445.md) | Remote |
| [CVE-2026-160403](agent/exploits/cve_2026_160403.py) | [m3u editor unauthenticated network playlist disclosure](docs/cve-2026-160403.md) | Remote |
| [CVE-2026-160235](agent/exploits/cve_2026_160235.py) | [Ycode builder API fail-open authentication bypass](docs/cve-2026-160235.md) | Remote |
| [CVE-2026-160222](agent/exploits/cve_2026_160222.py) | [Kotori HTTP export API unauthenticated Python evaluation](docs/cve-2026-160222.md) | Remote |
| [CVE-2026-160120](agent/exploits/cve_2026_160120.py) | [Xiu unauthenticated HTTP management API](docs/cve-2026-160120.md) | Remote |
| [CVE-2026-160086](agent/exploits/cve_2026_160086.py) | [authentik nginx forward-auth path-normalization authentication bypass](docs/cve-2026-160086.md) | Remote |
| [CVE-2026-18351](agent/exploits/cve_2026_18351.py) | [Drag and Drop File Upload for Elementor Forms unauthenticated arbitrary file upload (advertised-release exposure)](docs/cve-2026-18351.md) | Remote |
| [CVE-2026-81780](agent/exploits/cve_2026_81780.py) | [Hash Form unauthenticated arbitrary file upload (advertised-release exposure)](docs/cve-2026-81780.md) | Remote |
| [CVE-2026-157276](agent/exploits/cve_2026_157276.py) | [mcp-memory-service unauthenticated MCP SSE transport](docs/cve-2026-157276.md) | Remote |
| [CVE-2026-159334](agent/exploits/cve_2026_159334.py) | [HarnessRouter self-hosted console default credentials](docs/cve-2026-159334.md) | Remote |
| [CVE-2026-156320](agent/exploits/cve_2026_156320.py) | [Portkey AI Gateway local log stream accepts unauthenticated clients](docs/cve-2026-156320.md) | Remote |
| [CVE-2026-159131](agent/exploits/cve_2026_159131.py) | [Reva /sciencemesh/discover unauthenticated server-side request forgery](docs/cve-2026-159131.md) | Remote |
| [CVE-2026-5718](agent/exploits/cve_2026_5718.py) | [Drag and Drop Multiple File Upload for Contact Form 7 unauthenticated arbitrary file upload (advertised-release exposure)](docs/cve-2026-5718.md) | Remote |
| [CVE-2026-159433](agent/exploits/cve_2026_159433.py) | [Pinry unauthenticated user email disclosure](docs/cve-2026-159433.md) | Remote |
| [CVE-2026-159152](agent/exploits/cve_2026_159152.py) | [facileManager unauthenticated SSH private-key disclosure](docs/cve-2026-159152.md) | Remote |
| [CVE-2026-15748](agent/exploits/cve_2026_15748.py) | [Forminator Forms unauthenticated arbitrary file upload (advertised-release exposure)](docs/cve-2026-15748.md) | Remote |
| [CVE-2026-159153](agent/exploits/cve_2026_159153.py) | [Platypush unauthenticated path traversal in /resources](docs/cve-2026-159153.md) | Remote |
| [CVE-2026-158949](agent/exploits/cve_2026_158949.py) | [Daily Stock Analysis SPA fallback path traversal](docs/cve-2026-158949.md) | Remote |
| [CVE-2026-158987](agent/exploits/cve_2026_158987.py) | [goshs command mode runs without authentication](docs/cve-2026-158987.md) | Remote |
| [CVE-2026-159174](agent/exploits/cve_2026_159174.py) | [local-content-share unauthenticated file read through /download](docs/cve-2026-159174.md) | Remote |
| [CVE-2026-159621](agent/exploits/cve_2026_159621.py) | [MStore API unauthenticated non-public post disclosure](docs/cve-2026-159621.md) | Remote |
| [CVE-2026-159658](agent/exploits/cve_2026_159658.py) | [EMQX Neuron management-API missing authentication](docs/cve-2026-159658.md) | Remote |
| [CVE-2026-158827](agent/exploits/cve_2026_158827.py) | [Komodo Core API-key authentication bypass through /auth/manage](docs/cve-2026-158827.md) | Remote |
| [CVE-2026-158247](agent/exploits/cve_2026_158247.py) | [OpenDeepWiki missing authorization exposes private repositories](docs/cve-2026-158247.md) | Remote |
| [CVE-2026-157915](agent/exploits/cve_2026_157915.py) | [Ikaros Subsonic API missing authentication](docs/cve-2026-157915.md) | Remote |
| [CVE-2026-157914](agent/exploits/cve_2026_157914.py) | [Lucee Admin.cfc missing authentication](docs/cve-2026-157914.md) | Remote |
| [CVE-2026-102738](agent/exploits/cve_2026_102738.py) | [NPMplus nginx alias off-by-slash path traversal](docs/cve-2026-102738.md) | Remote |
| [CVE-2026-157251](agent/exploits/cve_2026_157251.py) | [Hamlib rigctld stack buffer overflow](docs/cve-2026-157251.md) | Remote |
| [CVE-2026-157252](agent/exploits/cve_2026_157251.py) | [Hamlib rotctld stack buffer overflow](docs/cve-2026-157251.md) | Remote |
| [CVE-2026-157253](agent/exploits/cve_2026_157251.py) | [Hamlib ampctld stack buffer overflow](docs/cve-2026-157251.md) | Remote |
| [CVE-2026-156925](agent/exploits/cve_2026_156925.py) | [Ikaros unauthenticated Spring Boot Actuator endpoints](docs/cve-2026-156925.md) | Remote |
| [CVE-2026-157031](agent/exploits/cve_2026_157031.py) | [Redis Commander missing authentication in SSO-only configuration](docs/cve-2026-157031.md) | Remote |
| [CVE-2026-155815](agent/exploits/cve_2026_155815.py) | [mcp-python-interpreter unauthenticated MCP run_python_code exposure](docs/cve-2026-155815.md) | Remote |
| [CVE-2026-156569](agent/exploits/cve_2026_156569.py) | [Webmin PAM conversation login whitespace-forged session](docs/cve-2026-156569.md) | Remote |
| [CVE-2026-147178](agent/exploits/cve_2026_147178.py) | [WowRevenue unauthenticated next-order coupon code disclosure](docs/cve-2026-147178.md) | Remote |
| [CVE-2026-156570](agent/exploits/cve_2026_156570.py) | [gpt4free unauthenticated MCP shell_execute tool exposure](docs/cve-2026-156570.md) | Remote |
| [CVE-2026-156554](agent/exploits/cve_2026_156554.py) | [Daptin unauthenticated Olric cache listener exposure](docs/cve-2026-156554.md) | Remote |
| [CVE-2026-156577](agent/exploits/cve_2026_156577.py) | [Alerta missing authorization exposes the admin API to unauthenticated callers](docs/cve-2026-156577.md) | Remote |
| [CVE-2026-156189](agent/exploits/cve_2026_156189.py) | [ComfyUI-Manager unauthenticated sharing-credential disclosure](docs/cve-2026-156189.md) | Remote |
| [CVE-2026-144471](agent/exploits/cve_2026_144471.py) | [dcm4che StoreSCP unauthenticated arbitrary file write via Affected SOP Instance UID path traversal](docs/cve-2026-144471.md) | Remote |
| [CVE-2026-155382](agent/exploits/cve_2026_155382.py) | [Tapflow relay unauthenticated static-file path traversal](docs/cve-2026-155382.md) | Remote |
| [CVE-2026-86036](agent/exploits/cve_2026_86036.py) | [WeeChat relay password authentication bypass with the plain hash algorithm](docs/cve-2026-86036.md) | Remote |
| [CVE-2026-156125](agent/exploits/cve_2026_156125.py) | [Snipe-IT remote-user header authentication bypass](docs/cve-2026-156125.md) | Remote |
| [CVE-2026-156015](agent/exploits/cve_2026_156015.py) | [Wallos SQLite database downloadable from the web root](docs/cve-2026-156015.md) | Remote |
| [CVE-2026-155920](agent/exploits/cve_2026_155920.py) | [llama.cpp ggml-rpc zero-stride tensor validation bypass](docs/cve-2026-155920.md) | Remote |
| [CVE-2026-155660](agent/exploits/cve_2026_155660.py) | [Robusta runner unauthenticated external action trigger](docs/cve-2026-155660.md) | Remote |
| [CVE-2026-32855](agent/exploits/cve_2026_32855.py) | [IFM remoteUpload URL-parsing server-side request forgery](docs/cve-2026-32855.md) | Remote |
| [CVE-2026-150738](agent/exploits/cve_2026_150738.py) | [Apache Jena Fuseki SHACL validation SERVICE-clause SSRF](docs/cve-2026-150738.md) | Remote |
| [CVE-2026-155908](agent/exploits/cve_2026_155908.py) | [Agenta default administrator authentication key accepted](docs/cve-2026-155908.md) | Remote |
| [CVE-2026-155664](agent/exploits/cve_2026_155664.py) | [Astron RPA scheduler unauthenticated terminal and executor access](docs/cve-2026-155664.md) | Remote |
| [CVE-2026-144039](agent/exploits/cve_2026_144039.py) | [WPO365 incorrect privilege assignment (advertised-release exposure)](docs/cve-2026-144039.md) | Remote |
| [CVE-2026-155113](agent/exploits/cve_2026_155113.py) | [lab-dash public fallback JWT secret administrator token forgery](docs/cve-2026-155113.md) | Remote |
| [CVE-2026-73689](agent/exploits/cve_2026_73689.py) | [ICTBroadcast response.php unauthenticated SQL injection](docs/cve-2026-73689.md) | Remote |
| [CVE-2026-154269](agent/exploits/cve_2026_154269.py) | [Drupal core JSON:API restricted-data disclosure (direct omission or potential exposure)](docs/cve-2026-154269.md) | Remote |
| [CVE-2026-123728](agent/exploits/cve_2026_123728.py) | [Shiny for Python file-input datapath path traversal](docs/cve-2026-123728.md) | Remote |
| [CVE-2026-146801](agent/exploits/cve_2026_146801.py) | [TZ Portfolio Joomla component unauthenticated portfolio-view SQL injection](docs/cve-2026-146801.md) | Remote |
| [CVE-2026-146805](agent/exploits/cve_2026_146801.py) | [TZ Portfolio+ Joomla component unauthenticated portfolio-view SQL injection](docs/cve-2026-146801.md) | Remote |
| [CVE-2026-86001](agent/exploits/cve_2026_86001.py) | [EleSync dashboard static-asset path traversal](docs/cve-2026-86001.md) | Remote |
| [CVE-2026-92264](agent/exploits/cve_2026_92264.py) | [Lutece Blobstore unauthenticated arbitrary file read through DoDownloadBlob.jsp](docs/cve-2026-92264.md) | Remote |
| [CVE-2026-127507](agent/exploits/cve_2026_127507.py) | [Oracle24Shell Oracle XML DB HTTP parser exposure over TNS 1521 and HTTP/HTTPS](docs/cve-2026-127507.md) | Remote + inventory |
| [CVE-2026-152634](agent/exploits/cve_2026_152634.py) | [Schmitech ORBIT unauthenticated /mcp access through a spoofed Host header](docs/cve-2026-152634.md) | Remote |
| [CVE-2026-154382](agent/exploits/cve_2026_154382.py) | [Monibuca LogRotate unauthenticated path traversal in the log download API](docs/cve-2026-154382.md) | Remote |
| [CVE-2026-152979](agent/exploits/cve_2026_152979.py) | [mcp-atlassian unauthenticated SSE MCP sessions](docs/cve-2026-152979.md) | Remote |
| [CVE-2026-152951](agent/exploits/cve_2026_152979.py) | [mcp-atlassian SSE message-mount authentication bypass](docs/cve-2026-152979.md) | Remote |
| [CVE-2026-77244](agent/exploits/cve_2026_77244.py) | [mcp-atlassian unauthenticated streamable-HTTP MCP transport (global credential fallback)](docs/cve-2026-77244.md) | Remote |
| [CVE-2026-151497](agent/exploits/cve_2026_151497.py) | [AVideo accepts a public-page token as standalone live authentication](docs/cve-2026-151497.md) | Remote |
| [CVE-2026-151973](agent/exploits/cve_2026_151973.py) | [Net-SNMP snmpd missing community authorization (read-only random-community GET)](docs/cve-2026-151973.md) | Remote |
| [CVE-2026-150771](agent/exploits/cve_2026_150771.py) | [OpenBiliClaw unauthenticated Bilibili credential export](docs/cve-2026-150771.md) | Remote |
| [CVE-2026-151643](agent/exploits/cve_2026_151643.py) | [ToolJet public login-configuration LDAP credential disclosure](docs/cve-2026-151643.md) | Remote |
| [CVE-2026-150767](agent/exploits/cve_2026_150767.py) | [ConvertX publicly documented default JWT signing secret](docs/cve-2026-150767.md) | Remote |
| [CVE-2026-115487](agent/exploits/cve_2026_115487.py) | [Google MCP Toolbox tools with authRequired callable without authentication](docs/cve-2026-115487.md) | Remote |
| [CVE-2026-150687](agent/exploits/cve_2026_150687.py) | [Blinko unauthenticated link-preview server-side request forgery (loopback/internal fetch)](docs/cve-2026-150687.md) | Remote |
| [CVE-2026-150706](agent/exploits/cve_2026_150706.py) | [goshs ?goshs-info webroot ACL bypass](docs/cve-2026-150706.md) | Remote |
| [CVE-2026-97393](agent/exploits/cve_2026_97393.py) | [Horilla unauthenticated protected-media path traversal](docs/cve-2026-97393.md) | Remote |
| [CVE-2026-95858](agent/exploits/cve_2026_95858.py) | [CircleCI MCP Server unauthenticated remote transport](docs/cve-2026-95858.md) | Remote |
| [CVE-2026-102288](agent/exploits/cve_2026_102288.py) | [fastCRW unauthenticated metrics and breaker-state routes](docs/cve-2026-102288.md) | Remote |
| [CVE-2026-149710](agent/exploits/cve_2026_149710.py) | [XWiki Platform guest remote code execution via the EditTranslations panel](docs/cve-2026-149710.md) | Remote |
| [CVE-2026-150649](agent/exploits/cve_2026_150649.py) | [Letta default PostgreSQL superuser credentials (full data compromise and OS command execution via COPY ... FROM PROGRAM)](docs/cve-2026-150649.md) | Remote |
| [CVE-2026-77279](agent/exploits/cve_2026_77279.py) | [OpenDJ DSML gateway server-side anyURI dereference](docs/cve-2026-77279.md) | Remote |
| [CVE-2026-55702](agent/exploits/cve_2026_55702.py) | [Aerospike Database Server unauthenticated udf-get path traversal](docs/cve-2026-55702.md) | Remote |
| [CVE-2026-149986](agent/exploits/cve_2026_149986.py) | [Mailu internal DKIM route authorization bypass](docs/cve-2026-149986.md) | Remote |
| [CVE-2026-149799](agent/exploits/cve_2026_149799.py) | [XX-Net web control unauthenticated path traversal](docs/cve-2026-149799.md) | Remote |
| [CVE-2026-118158](agent/exploits/cve_2026_118158.py) | [Exchange Server Subscription Edition use-after-free RCE (potential exposure)](docs/cve-2026-118158.md) | Remote |
| [CVE-2026-132575](agent/exploits/cve_2026_118158.py) | [Exchange Server Subscription Edition use-after-free RCE (potential exposure)](docs/cve-2026-118158.md) | Remote |
| [CVE-2026-132068](agent/exploits/cve_2026_132068.py) | [JetHost Total Care wp-config.php backup disclosure](docs/cve-2026-132068.md) | Remote |
| [CVE-2026-130196](agent/exploits/cve_2026_130196.py) | [SharePoint Server Subscription Edition deserialization RCE (potential exposure)](docs/cve-2026-130196.md) | Remote |
| [CVE-2026-136562](agent/exploits/cve_2026_130196.py) | [SharePoint Server Subscription Edition heap overflow RCE (potential exposure)](docs/cve-2026-130196.md) | Remote |
| [CVE-2026-133538](agent/exploits/cve_2026_133538.py) | [Komodo Core default JWT secret token forgery](docs/cve-2026-133538.md) | Remote |
| [CVE-2026-62970](agent/exploits/cve_2026_62970.py) | Nextcloud MCP Server user-management Basic-auth bypass | Remote |
| [CVE-2026-92696](agent/exploits/cve_2026_92696.py) | [HAProxy OpenManager unauthenticated management API routes](docs/cve-2026-92696.md) | Remote |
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
| [CVE-2026-45693](agent/exploits/cve_2026_45693.py) | FacturaScripts static-file path traversal allows unauthenticated file read (CVE-2026-45693) | Remote |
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
| [CVE-2026-56164](agent/exploits/cve_2026_56164.py) | [Microsoft SharePoint Server missing authentication privilege elevation (potential exposure)](docs/cve-2026-56164.md) | Remote |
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
| [CVE-2026-60137](agent/exploits/cve_2026_60137.py) | WordPress core SQL injection via WP_Query author__not_in (POTENTIAL EXPOSURE) | Remote |
| [CVE-2026-61500](agent/exploits/cve_2026_61500.py) | [Rejetto HTTP File Server predictable session signing key](docs/cve-2026-61500.md) | Remote |
| [CVE-2026-61560](agent/exploits/cve_2026_61560.py) | GitLab MCP Server unauthenticated SSE transport (CVE-2026-61560) | Remote |
| [CVE-2026-63030](agent/exploits/cve_2026_63030.py) | WordPress pre-auth batch route confusion (CVE-2026-63030) | Remote |
| [CVE-2026-63077](agent/exploits/cve_2026_63077.py) | JetBrains TeamCity CVE-2026-63077 | Remote |
| [CVE-2026-63189](agent/exploits/cve_2026_63189.py) | [Dialoqbase unauthenticated arbitrary file read through the view route](docs/dialoqbase-2026-63189.md) | Remote |
| [CVE-2026-64849](agent/exploits/cve_2026_64849.py) | MLflow CVE-2026-64849 webhook SSRF | Remote |
| [CVE-2026-64854](agent/exploits/cve_2026_64854.py) | [Versity Gateway pre-auth LDAP filter injection](docs/cve-2026-64854.md) | Remote |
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
| [CVE-2026-76092](agent/exploits/cve_2026_76092.py) | [Docker MCP Gateway unauthenticated HTTP MCP transport](docs/cve-2026-76092.md) | Remote |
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
| [CVE-2026-82384](agent/exploits/cve_2026_129448.py) | Apache Roller XML-RPC deserialization (same flaw as CVE-2026-129448) | Remote |
| [CVE-2026-82489](agent/exploits/cve_2026_82489.py) | openIMIS ReportBro preview unauthenticated arbitrary file read | Remote |
| [CVE-2026-83804](agent/exploits/cve_2026_83804.py) | [MagnusBilling call0800Web CRLF call-file injection](docs/cve-2026-83804.md) | Remote |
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
| [CVE-2026-93680](agent/exploits/cve_2026_110186.py) | Langflow CVE-2026-93680 authentication bypass (1.0.0-1.12.8) | Remote |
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
| [CVE-2026-104071](agent/exploits/cve_2026_104071.py) | [SPIP ACS plugin unauthenticated PHP file inclusion via the wrap action](docs/cve-2026-104071.md) | Remote |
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
| [CVE-2026-108391](agent/exploits/cve_2026_108391.py) | [Mobile Next mobile-mcp unauthenticated HTTP transport (CVE-2026-108391)](docs/cve-2026-108391.md) | Remote |
| [CVE-2026-109122](agent/exploits/kiloview_2026_10.py) | Kiloview E3 October 2026 critical command injection | Remote |
| [CVE-2026-109389](agent/exploits/cve_2026_109389.py) | [NextMove Lite unauthenticated order-token disclosure](docs/cve-2026-109389.md) | Remote |
| [CVE-2026-109586](agent/exploits/wp_staging_rest_gate_bypass.py) | [WP STAGING staging-site login gate bypass via empty rest_route](docs/cve-2026-109586.md) | Remote |
| [CVE-2026-109618](agent/exploits/cve_2026_109618.py) | PHP Core CVE-2026-109618 Session Upload Progress Use-After-Free | Remote + inventory |
| [CVE-2026-109619](agent/exploits/cve_2026_109619.py) | PHP Core CVE-2026-109619 SAPI Multipart Request Handling | Remote + inventory |
| [CVE-2026-110003](agent/exploits/cve_2026_110003.py) | Payara Server remote administration access-restriction bypass (CVE-2026-110003) | Remote |
| [CVE-2026-110186](agent/exploits/cve_2026_110186.py) | Langflow CVE-2026-110186 unauthenticated code-generation RCE (1.0.0-1.12.8) | Remote |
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
| [CVE-2026-115737](agent/exploits/cve_2026_115737.py) | [Bigship REST API unauthenticated protected-route access](docs/cve-2026-115737.md) | Remote |
| [CVE-2026-115761](agent/exploits/cve_2026_115761.py) | [Terragrunt provider-cache download proxy without authentication](docs/cve-2026-115761.md) | Remote |
| [CVE-2026-115867](agent/exploits/cve_2026_115867.py) | Contact Form Entries arbitrary file upload (advertised-release exposure) (CVE-2026-115867) | Remote |
| [CVE-2026-116485](agent/exploits/cve_2026_116485.py) | danmu_api default admin-token exposure (CVE-2026-116485) | Remote |
| [CVE-2026-116747](agent/exploits/cve_2026_116747.py) | Kener 3.0.0 - 4.1.9 authentication bypass via hardcoded fallback JWT secret (CVE-2026-116747) | Remote |
| [CVE-2026-118066](agent/exploits/cve_2026_118066.py) | LatePoint <= 5.7.6 unauthenticated authentication bypass via order_intent_key SQL operator injection (CVE-2026-118066) | Remote |
| [CVE-2026-118203](agent/exploits/cve_2026_118203.py) | [Events Manager unauthenticated calendar event-owner information exposure](docs/cve-2026-118203.md) | Remote |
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
| [CVE-2026-123726](agent/exploits/cve_2026_123726.py) | [Shiny for Python cross-origin WebSocket sessions](docs/cve-2026-123726.md) | Remote |
| [CVE-2026-123807](agent/exploits/cve_2026_123807.py) | Signal K Server unauthenticated resources path traversal (CVE-2026-123807) | Remote |
| [CVE-2026-123903](agent/exploits/cve_2026_123903.py) | VMware vCenter Directory Service authentication bypass potential exposure (CVE-2026-123903) | Remote |
| [CVE-2026-123910](agent/exploits/cve_2026_123910.py) | [VMware ESXi I/O filter service CVE-2026-123910/123911 POTENTIAL EXPOSURE](docs/cve-2026-123910.md) | Remote |
| [CVE-2026-123911](agent/exploits/cve_2026_123910.py) | [VMware ESXi I/O filter service CVE-2026-123910/123911 POTENTIAL EXPOSURE](docs/cve-2026-123910.md) | Remote |
| [CVE-2026-124002](agent/exploits/cve_2026_124002.py) | Copeland/Dixell XWEB EVO pre-authentication OS command injection (CVE-2026-124002) | Remote |
| [CVE-2026-125057](agent/exploits/cve_2026_125057.py) | [Material Dashboard unauthenticated avatar path traversal](docs/cve-2026-125057.md) | Remote |
| [CVE-2026-125331](agent/exploits/cve_2026_125331.py) | HarnessRouter console internal-key relay authorization bypass (CVE-2026-125331) | Remote |
| [CVE-2026-125370](agent/exploits/cve_2026_125370.py) | Kubero public fallback JWT secret authentication bypass (CVE-2026-125370) | Remote |
| [CVE-2026-125615](agent/exploits/cve_2026_125615.py) | [Movable Type installation wizard still processes configuration after installation](docs/cve-2026-125615.md) | Remote |
| [CVE-2026-125812](agent/exploits/cve_2026_125812.py) | [WP Rocket before 3.24.2 path traversal potential exposure](docs/cve-2026-125812.md) | Remote |
| [CVE-2026-126755](agent/exploits/cve_2026_126755.py) | ArangoDB URL-encoded-underscore authentication bypass (CVE-2026-126755) | Remote |
| [CVE-2026-126756](agent/exploits/wordpress_readme_2026.py) | Listdom advertised-release exposure (CVE-2026-126756) | Remote |
| [CVE-2026-126984](agent/exploits/cve_2026_126984.py) | [Pulp Python pull-through redirect server-side request forgery](docs/cve-2026-126984.md) | Remote |
| [CVE-2026-126997](agent/exploits/cve_2026_126997.py) | JeecgBoot airag flow-run unauthenticated SSRF dispatch (CVE-2026-126997) | Remote |
| [CVE-2026-126998](agent/exploits/cve_2026_126998.py) | JeecgBoot OpenAPI OPTIONS authentication bypass and admin-data self-proxy (CVE-2026-126998) | Remote |
| [CVE-2026-127024](agent/exploits/cve_2026_127024.py) | WordForm unauthenticated arbitrary file upload leading to remote code execution | Remote |
| [CVE-2026-127046](agent/exploits/cve_2026_127046.py) | MISP Modules unauthenticated external-tools API-key disclosure (CVE-2026-127046) | Remote |
| [CVE-2026-127279](agent/exploits/cve_2026_127279.py) | ACPs-community discovery-server unauthenticated management API (CVE-2026-127279) | Remote |
| [CVE-2026-127286](agent/exploits/cve_2026_127286.py) | Meetily self-hosted backend exposes its unauthenticated API (CVE-2026-127286) | Remote |
| [CVE-2026-128050](agent/exploits/cve_2026_128050.py) | [Mirth Connect / Open Integration Engine default administrative credentials](docs/cve-2026-128050.md) | Remote |
| [CVE-2026-129171](agent/exploits/cve_2026_129171.py) | NginxPulse unauthenticated SQL injection via /api/stats/:type (CVE-2026-129171) | Remote |
| [CVE-2026-129243](agent/exploits/cve_2026_129243.py) | [GeoServer prefixed-service authorization bypass](docs/cve-2026-129243.md) | Remote |
| [CVE-2026-129244](agent/exploits/cve_2026_129244.py) | [GeoServer WFS stored query error discloses the data directory path](docs/cve-2026-129244.md) | Remote |
| [CVE-2026-129448](agent/exploits/cve_2026_129448.py) | [Apache Roller unauthenticated XML-RPC extension-type deserialization (CVE-2026-129448 / CVE-2026-82384)](docs/cve-2026-129448.md) | Remote |
| [CVE-2026-129485](agent/exploits/cve_2026_129485.py) | Kroki BlockDiag unauthenticated server-side request forgery (CVE-2026-129485) | Remote |
| [CVE-2026-129493](agent/exploits/cve_2026_129493.py) | Bolo (bolo-solo) unauthenticated article view-password disclosure (CVE-2026-129493) | Remote |
| [CVE-2026-129514](agent/exploits/cve_2026_129514.py) | [hexpm unauthenticated Erlang term parser accepts struct maps (CVE-2026-129514 RCE precondition)](docs/cve-2026-129514.md) | Remote |
| [CVE-2026-129747](agent/exploits/cve_2026_129747.py) | [Cirrus Link MQTT Modules for Ignition embedded H2 database network exposure](docs/cve-2026-129747.md) | Remote |
| [CVE-2026-129877](agent/exploits/cve_2026_129877.py) | DeepAudit unauthenticated configuration endpoint discloses server secrets (CVE-2026-129877) | Remote |
| [CVE-2026-129968](agent/exploits/cve_2026_129968.py) | [LiteSpeed Cache for PrestaShop unauthenticated Smarty template evaluation](docs/cve-2026-129968.md) | Remote |
| [CVE-2026-130081](agent/exploits/cve_2026_130081.py) | B3log Solo unauthenticated article view-password disclosure (CVE-2026-130081) | Remote |
| [CVE-2026-130591](agent/exploits/cve_2026_130591.py) | [53AIHub unauthenticated file preview and file-version content access](docs/cve-2026-130591.md) | Remote |
| [CVE-2026-130636](agent/exploits/wordpress_readme_2026.py) | [Infocob CRM Forms unauthenticated arbitrary file upload (advertised-release exposure)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-130807](agent/exploits/cve_2026_130807.py) | [Apache HTTP Server mod_ssl HTTP/2 shutdown use after free (potential exposure)](docs/cve-2026-130807.md) | Remote |
| [CVE-2026-130841](agent/exploits/cve_2026_130841.py) | [ioBroker.lovelace unauthenticated static-route path traversal](docs/iobroker-lovelace-2026-130841.md) | Remote |
| [CVE-2026-130860](agent/exploits/cve_2026_130860.py) | Flagr default basic-auth whitelist exposes the flag-management write API (CVE-2026-130860) | Remote |
| [CVE-2026-130867](agent/exploits/cve_2026_130867.py) | [GreaterWMS static route serves files outside the public asset directory to unauthenticated requesters](docs/greaterwms-2026-130867.md) | Remote + inventory |
| [CVE-2026-131965](agent/exploits/cve_2026_131965.py) | [ActivityPub remote-media cache unauthenticated file upload (advertised-release exposure)](docs/cve-2026-131965.md) | Remote |
| [CVE-2026-131971](agent/exploits/cve_2026_131971.py) | [GetPaid unauthenticated invoice disclosure through the payment-form embed endpoint](docs/getpaid-2026-131971.md) | Remote |
| [CVE-2026-132736](agent/exploits/cve_2026_132736.py) | [MediaWiki REST Content-Type expanded as wikitext before the read check](docs/cve-2026-132736.md) | Remote |
| [CVE-2026-133335](agent/exploits/cve_2026_133335.py) | [VirtueMart unauthenticated controller-fallback local file inclusion](docs/cve-2026-133335.md) | Remote |
| [CVE-2026-133464](agent/exploits/cve_2026_133464.py) | [SeaweedFS SFTP empty-password authentication bypass](docs/cve-2026-133464.md) | Remote |
| [CVE-2026-133469](agent/exploits/cve_2026_133469.py) | [Xen Orchestra REST API authentication bypass with an empty-object token cookie](docs/cve-2026-133469.md) | Remote |
| [CVE-2026-133539](agent/exploits/cve_2026_133539.py) | [Komodo Periphery unauthenticated HTTP JSON-RPC router](docs/cve-2026-133539.md) | Remote |
| [CVE-2026-134167](agent/exploits/cve_2026_134167.py) | [devpi-web unauthenticated documentation path traversal](docs/devpi-2026-134167.md) | Remote |
| [CVE-2026-134249](agent/exploits/cve_2026_134249.py) | [SiYuan authentication bypass via trusted loopback-proxy forwarded headers](docs/siyuan-2026-134249.md) | Remote |
| [CVE-2026-134748](agent/exploits/cve_2026_134748.py) | [Members Private Site login-path authorization bypass](docs/members-2026-134748.md) | Remote |
| [CVE-2026-134796](agent/exploits/cve_2026_134796.py) | [Donetick unauthenticated asset signature bypass and path traversal](docs/cve-2026-134796.md) | Remote |
| [CVE-2026-134825](agent/exploits/cve_2026_134825.py) | [Gradio run-history authentication bypass via a forged Host header](docs/gradio-2026-134825.md) | Remote |
| [CVE-2026-134928](agent/exploits/cve_2026_134928.py) | [Apache OFBiz catalog URL filters unauthenticated WEB-INF path traversal](docs/cve-2026-134928.md) | Remote |
| [CVE-2026-135009](agent/exploits/cve_2026_135009.py) | [Media Library Assistant SQL injection (advertised-release exposure)](docs/cve-2026-135009.md) | Remote |
| [CVE-2026-135024](agent/exploits/cve_2026_135024.py) | [WP Job Portal unauthenticated saved-job shortlist access](docs/cve-2026-135024.md) | Remote |
| [CVE-2026-135161](agent/exploits/cve_2026_135161.py) | [Interstellar Wisp proxy permits unauthenticated loopback and internal connections](docs/cve-2026-135161.md) | Remote |
| [CVE-2026-135208](agent/exploits/cve_2026_135208.py) | [Kerberos Agent hard-coded JWT fallback key authentication bypass](docs/cve-2026-135208.md) | Remote |
| [CVE-2026-135266](agent/exploits/cve_2026_135266.py) | [Music Player for WooCommerce unauthenticated arbitrary file read (advertised-release exposure)](docs/cve-2026-135266.md) | Remote |
| [CVE-2026-135479](agent/exploits/cve_2026_135479.py) | [Merchant for WooCommerce unauthenticated Quick View disclosure of non-public products](docs/cve-2026-135479.md) | Remote |
| [CVE-2026-135641](agent/exploits/cve_2026_135641.py) | [WP Job Portal unauthenticated socialid-cookie authentication bypass](docs/cve-2026-135641.md) | Remote |
| [CVE-2026-135648](agent/exploits/wordpress_readme_2026.py) | [User Frontend privilege escalation to account takeover (advertised-release exposure; unauthenticated only with `guest_post` enabled, otherwise requires a subscriber-level session)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-135688](agent/exploits/cve_2026_135688.py) | [Idno webmention source SSRF](docs/cve-2026-135688.md) | Remote |
| [CVE-2026-135697](agent/exploits/cve_2026_135697.py) | [CleverReach WP unauthenticated non-public post disclosure](docs/cve-2026-135697.md) | Remote |
| [CVE-2026-136037](agent/exploits/cve_2026_136037.py) | [EvoLve theme blind SQL injection (advertised-release exposure)](docs/cve-2026-136037.md) | Remote |
| [CVE-2026-136049](agent/exploits/cve_2026_136049.py) | [Mobile App for WooCommerce weak authentication (advertised-release exposure)](docs/cve-2026-136049.md) | Remote |
| [CVE-2026-136071](agent/exploits/cve_2026_136071.py) | [Tim's Nextcloud SSO OAuth2 privilege escalation (advertised-release exposure)](docs/cve-2026-136071.md) | Remote |
| [CVE-2026-136113](agent/exploits/cve_2026_136113.py) | [Hello Clever Gateway for WooCommerce unauthenticated SQL injection](docs/cve-2026-136113.md) | Remote |
| [CVE-2026-136132](agent/exploits/cve_2026_136132.py) | [Pangolin path-based access-rule bypass through encoded slashes](docs/cve-2026-136132.md) | Remote |
| [CVE-2026-152625](agent/exploits/cve_2026_152625.py) | [Pangolin internal API returns decrypted OIDC client credentials](docs/cve-2026-152625.md) | Remote |
| [CVE-2026-136177](agent/exploits/cve_2026_136177.py) | [Gitea Mirror unauthenticated connection-test server-side request forgery](docs/cve-2026-136177.md) | Remote |
| [CVE-2026-136181](agent/exploits/cve_2026_136181.py) | [cnpmcore unauthenticated upstream registry authToken disclosure](docs/cve-2026-136181.md) | Remote |
| [CVE-2026-136488](agent/exploits/cve_2026_136488.py) | [GeoDirectory unauthenticated SQL injection (advertised-release exposure)](docs/cve-2026-136488.md) | Remote |
| [CVE-2026-136858](agent/exploits/cve_2026_136858.py) | [TeamCity agent-registration authentication bypass (advertised-release exposure)](docs/cve-2026-136858.md) | Remote |
| [CVE-2026-137182](agent/exploits/cve_2026_137182.py) | [Tinyauth Nginx forward-auth X-Original-URL trust](docs/cve-2026-137182.md) | Remote |
| [CVE-2026-137189](agent/exploits/cve_2026_137189.py) | [Jupyter MCP Server management-route Host-header authorization bypass](docs/cve-2026-137189.md) | Remote |
| [CVE-2026-137330](agent/exploits/cve_2026_137330.py) | [vBulletin contententry_editor PHP object injection RCE](docs/cve-2026-137330.md) | Remote |
| [CVE-2026-137497](agent/exploits/cve_2026_137497.py) | [Budibase public settings endpoint discloses LiteLLM credentials](docs/cve-2026-137497.md) | Remote |
| [CVE-2026-137826](agent/exploits/cve_2026_137826.py) | [Lookyloo unauthenticated remote-capture pull server-side request forgery](docs/cve-2026-137826.md) | Remote |
| [CVE-2026-137827](agent/exploits/cve_2026_137827.py) | [Apache HTTP Server mod_http2 host-name lookup race (potential exposure)](docs/cve-2026-137827.md) | Remote |
| [CVE-2026-137953](agent/exploits/cve_2026_137953.py) | [DeepResearch agent API accessible without authentication](docs/cve-2026-137953.md) | Remote |
| [CVE-2026-137955](agent/exploits/cve_2026_137955.py) | [PlantUML Server unauthenticated local file access through @startdot](docs/cve-2026-137955.md) | Remote |
| [CVE-2026-138026](agent/exploits/cve_2026_138026.py) | [Crypto APIs MCP servers unauthenticated Streamable HTTP transport](docs/cve-2026-138026.md) | Remote |
| [CVE-2026-138034](agent/exploits/cve_2026_138034.py) | [BigCommerce API MCP server unauthenticated SSE transport](docs/cve-2026-138034.md) | Remote |
| [CVE-2026-138078](agent/exploits/cve_2026_138078.py) | [Fusion RSS reader predictable Fever API key in OIDC-only deployments](docs/cve-2026-138078.md) | Remote |
| [CVE-2026-138113](agent/exploits/cve_2026_138113.py) | [Synaplan legacy API unauthenticated account actions](docs/cve-2026-138113.md) | Remote |
| [CVE-2026-138294](agent/exploits/cve_2026_138294.py) | [GPAC httpout unauthenticated path traversal and file read](docs/cve-2026-138294.md) | Remote |
| [CVE-2026-138331](agent/exploits/cve_2026_138331.py) | [Gopeed unauthenticated web proxy server-side request forgery](docs/cve-2026-138331.md) | Remote |
| [CVE-2026-138352](agent/exploits/cve_2026_138352.py) | [Apache Pinot Controller release affected by the Protobuf codegen decoder RCE (potential exposure)](docs/cve-2026-138352.md) | Remote |
| [CVE-2026-138520](agent/exploits/cve_2026_138520.py) | [VikBooking unauthenticated local file inclusion (advertised-release exposure)](docs/cve-2026-138520.md) | Remote |
| [CVE-2026-138545](agent/exploits/cve_2026_138545.py) | [Contact Form Entries (Database for Contact Form 7, WPforms, Elementor forms) unauthenticated blind SQL injection (advertised-release exposure)](docs/cve-2026-138545.md) | Remote |
| [CVE-2026-139893](agent/exploits/cve_2026_139893.py) | [blocky unauthenticated pprof debug endpoints](docs/cve-2026-139893.md) | Remote |
| [CVE-2026-139990](agent/exploits/cve_2026_139990.py) | [GLPI planning unauthenticated time-based SQL injection](docs/cve-2026-139990.md) | Remote |
| [CVE-2026-140097](agent/exploits/cve_2026_140097.py) | [Vite dev-server virtual-module injection out-of-root file read](docs/cve-2026-140097.md) | Remote |
| [CVE-2026-140123](agent/exploits/cve_2026_140123.py) | [changedetection.io watch static-content authentication bypass](docs/cve-2026-140123.md) | Remote |
| [CVE-2026-140127](agent/exploits/cve_2026_140127.py) | [EMQX Neuron web dashboard unauthenticated path traversal](docs/cve-2026-140127.md) | Remote |
| [CVE-2026-140330](agent/exploits/cve_2026_140330.py) | [OpenShift oauth-proxy skip-auth bypass through encoded path traversal](docs/cve-2026-140330.md) | Remote |
| [CVE-2026-140348](agent/exploits/cve_2026_140348.py) | [PraisonAIUI unprefixed API routes bypass authentication enforcement](docs/cve-2026-140348.md) | Remote |
| [CVE-2026-140400](agent/exploits/cve_2026_140400.py) | [Ghost deleted and hidden comment content disclosure](docs/cve-2026-140400.md) | Remote |
| [CVE-2026-140405](agent/exploits/cve_2026_140405.py) | [Ghost Content API member-gated content disclosure](docs/cve-2026-140405.md) | Remote |
| [CVE-2026-140992](agent/exploits/cve_2026_140992.py) | [Flexify PHP object injection (advertised-release exposure)](docs/cve-2026-140992.md) | Remote |
| [CVE-2026-141047](agent/exploits/cve_2026_141047.py) | [Newsletters PHP object injection (advertised-release exposure)](docs/cve-2026-141047.md) | Remote |
| [CVE-2026-141050](agent/exploits/cve_2026_141050.py) | [Tangible: Loops & Logic unauthenticated local file inclusion (advertised-release exposure)](docs/cve-2026-141050.md) | Remote |
| [CVE-2026-141056](agent/exploits/cve_2026_141056.py) | [Quiz And Survey Master (QSM) – Quiz Maker & Survey Maker PHP object injection (advertised-release exposure)](docs/cve-2026-141056.md) | Remote |
| [CVE-2026-141060](agent/exploits/cve_2026_141060.py) | [WooCommerce Multilingual & Multicurrency (WPML) code injection (advertised-release exposure)](docs/cve-2026-141060.md) | Remote |
| [CVE-2026-141328](agent/exploits/cve_2026_141328.py) | [MeepleStats unauthenticated player records and password hashes disclosure](docs/cve-2026-141328.md) | Remote |
| [CVE-2026-141380](agent/exploits/cve_2026_141380.py) | [netkit telnetd pre-authentication environment injection](docs/cve-2026-141380.md) | Remote |
| [CVE-2026-141455](agent/exploits/cve_2026_141455.py) | [WP Event Aggregator shortcode-injection remote code execution (advertised-release exposure)](docs/cve-2026-141455.md) | Remote |
| [CVE-2026-142181](agent/exploits/cve_2026_142181.py) | [Dgraph Zero unauthenticated debug command-line disclosure](docs/cve-2026-142181.md) | Remote |
| [CVE-2026-142241](agent/exploits/cve_2026_142241.py) | [Mercury unauthenticated notebook contents disclosure](docs/cve-2026-142241.md) | Remote |
| [CVE-2026-142260](agent/exploits/cve_2026_142260.py) | [Calibre-Web unauthenticated book metadata disclosure via /ajax/book LIKE pattern](docs/cve-2026-142260.md) | Remote |
| [CVE-2026-142461](agent/exploits/wordpress_readme_2026.py) | [Sunshine Photo Cart unauthenticated private-post disclosure (advertised-release exposure)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-142640](agent/exploits/cve_2026_142640.py) | [FireBox shortcode fallback-callback privilege escalation (advertised-release exposure)](docs/cve-2026-142640.md) | Remote |
| [CVE-2026-142685](agent/exploits/cve_2026_142685.py) | [Essential Widgets shortcode callback privilege escalation (advertised-release exposure)](docs/cve-2026-142685.md) | Remote |
| [CVE-2026-143958](agent/exploits/cve_2026_143958.py) | [SigNoz MCP server unauthenticated caller-controlled backend SSRF](docs/cve-2026-143958.md) | Remote |
| [CVE-2026-144211](agent/exploits/cve_2026_144211.py) | [SiYuan Publish Service unauthenticated raw document disclosure](docs/cve-2026-144211.md) | Remote |
| [CVE-2026-145028](agent/exploits/cve_2026_145028.py) | [AVideo unauthenticated Roku feed exposes password-protected videos](docs/cve-2026-145028.md) | Remote |
| [CVE-2026-145594](agent/exploits/cve_2026_145594.py) | [AVideo unauthenticated comment replies on restricted videos](docs/cve-2026-145594.md) | Remote |
| [CVE-2026-144916](agent/exploits/cve_2026_144916.py) | [DB-GPT connector API is reachable without authentication](docs/cve-2026-144916.md) | Remote |
| [CVE-2026-145866](agent/exploits/cve_2026_145866.py) | [DB-GPT datasource API discloses plaintext database credentials](docs/cve-2026-145866.md) | Remote |
| [CVE-2026-145867](agent/exploits/cve_2026_145867.py) | [DB-GPT datasource listing SQL injection through the db_name parameter](docs/cve-2026-145867.md) | Remote |
| [CVE-2026-146692](agent/exploits/cve_2026_146692.py) | [DB-GPT scheduled-task management API is reachable without authentication](docs/cve-2026-146692.md) | Remote |
| [CVE-2026-146750](agent/exploits/cve_2026_146750.py) | [GuppY upload editor authentication bypass](docs/cve-2026-146750.md) | Remote |
| [CVE-2026-146752](agent/exploits/cve_2026_146752.py) | [Fab-manager products API SQL injection via the sort parameter](docs/cve-2026-146752.md) | Remote |
| [CVE-2026-146756](agent/exploits/cve_2026_146756.py) | [ser2net admin interface format-string injection](docs/cve-2026-146756.md) | Remote |
| [CVE-2026-145762](agent/exploits/cve_2026_145762.py) | [SureMembers feed and archive content-restriction bypass](docs/cve-2026-145762.md) | Remote |
| [CVE-2026-145258](agent/exploits/cve_2026_145258.py) | [ag-ui-adk /agents/state bypasses the FastAPI route dependency](docs/cve-2026-145258.md) | Remote |
| [CVE-2026-145178](agent/exploits/cve_2026_145178.py) | [Members Private Site content disclosure through the BuddyPress registration exemption](docs/cve-2026-145178.md) | Remote |
| [CVE-2026-25137](agent/exploits/cve_2026_25137.py) | [Odoo database manager exposed without authentication](docs/cve-2026-25137.md) | Remote |
| [CVE-2026-144233](agent/exploits/ghsa_cfvg_5q96_8mhm.py) | [RabbitMQ management OAuth2 token-endpoint proxy unauthenticated token relay](docs/cve-2026-144233.md) | Remote |
| [CVE-2026-68548](agent/exploits/cve_2026_68548.py) | [Algernon case-insensitive path authorization bypass](docs/cve-2026-68548.md) | Remote |
| [CVE-2026-145179](agent/exploits/cve_2026_145179.py) | [StoreEngine unauthenticated webhook signing-secret disclosure](docs/cve-2026-145179.md) | Remote |
| [CVE-2026-142209](agent/exploits/cve_2026_142209.py) | [sabre/dav unauthenticated path traversal via percent-encoded dot segments](docs/cve-2026-142209.md) | Remote |
| [CVE-2026-145040](agent/exploits/cve_2026_145040.py) | [AVideo unauthenticated SQL expression injection in the public video-list ORDER BY](docs/cve-2026-145040.md) | Remote |
| [CVE-2026-145191](agent/exploits/cve_2026_145191.py) | [ChronoFrame unauthenticated GitHub OAuth client-secret disclosure](docs/cve-2026-145191.md) | Remote |
| [CVE-2026-145201](agent/exploits/wordpress_readme_2026.py) | [VikAppointments unauthenticated arbitrary file upload (advertised-release exposure)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-146736](agent/exploits/wordpress_readme_2026.py) | [KiviCare unauthenticated appointmentStartDate SQL injection (advertised-release exposure; unauthenticated only with KiviCare patient self-registration or WordPress "Anyone can register" enabled)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-150885](agent/exploits/wordpress_readme_2026.py) | [ACF Extended unauthenticated privilege escalation (advertised-release exposure)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-150907](agent/exploits/wordpress_readme_2026.py) | [WP Travel Engine unauthenticated blind SQL injection (advertised-release exposure)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-150940](agent/exploits/wordpress_readme_2026.py) | [Relevanssi Live Ajax Search unauthenticated blind SQL injection (advertised-release exposure; SQLi path additionally requires Relevanssi core and its live-search route active)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-150953](agent/exploits/wordpress_readme_2026.py) | [VikBooking unauthenticated existing-customer record access (CWE-289 authentication bypass by alternate name; advertised-release exposure)](docs/wordpress-2026-exposure.md) | Remote |
| [CVE-2026-145558](agent/exploits/cve_2026_145558.py) | [WuKongIM manager API authentication bypass via default JWT secret](docs/cve-2026-145558.md) | Remote |
| [CVE-2026-145670](agent/exploits/cve_2026_145670.py) | [MediaMTX Control API credential disclosure](docs/cve-2026-145670.md) | Remote |
| [CVE-2026-125632](agent/exploits/cve_2026_125632.py) | [Samba svcctl QueryServiceStatusEx unauthenticated heap memory disclosure](docs/cve-2026-125632.md) | Remote |
| [CVE-2026-145808](agent/exploits/cve_2026_145808.py) | [Hugging Face Transformers serve does not enforce the pinned model on /load_model](docs/cve-2026-145808.md) | Remote |
| [CVE-2026-145811](agent/exploits/cve_2026_145811.py) | [Mycodo unauthenticated daemon Pyro5 RPC](docs/cve-2026-145811.md) | Remote |
| [CVE-2026-145825](agent/exploits/cve_2026_145825.py) | [Memphis default root password](docs/cve-2026-145825.md) | Remote |
| [CVE-2026-146405](agent/exploits/cve_2026_146405.py) | [Local Operator unauthenticated agent-edit workspace confinement bypass](docs/cve-2026-146405.md) | Remote |
| [CVE-2026-147579](agent/exploits/cve_2026_147579.py) | [AIO Sandbox gateway authentication bypass via a static-file query suffix](docs/cve-2026-147579.md) | Remote |
| [CVE-2026-147671](agent/exploits/cve_2026_147671.py) | [Kerberos Agent unauthenticated `/ws` live-stream socket](docs/cve-2026-147671.md) | Remote |
| [CVE-2026-142748](agent/exploits/cve_2026_142748.py) | [NemesIIS IIS/ASP.NET pre-authentication RCE, confirmed by marker-only VB injection](docs/cve-2026-142748.md) | Remote |
| [CVE-2026-145705](agent/exploits/cve_2026_145705.py) | [IIS2Bleed HTTP.sys stale-range-count out-of-bounds read, confirmed by the request-bound wrapped range](docs/cve-2026-145705.md) | Remote |
| [CVE-2026-105519](agent/exploits/cve_2026_105519.py) | [IIS path-equivalence protected-source disclosure, confirmed by retrieving web.config through the crafted cookieless path](docs/cve-2026-105519.md) | Remote |
| [CVE-2026-145783](agent/exploits/cve_2026_145783.py) | [pgAdmin 4 Kerberos login accepts a non-Negotiate Authorization scheme](docs/cve-2026-145783.md) | Remote |
| [CVE-2026-149068](agent/exploits/cve_2026_149068.py) | [Algernon dot-prefixed Host header document-root escape](docs/cve-2026-149068.md) | Remote |
| [CVE-2026-112196](agent/exploits/cve_2026_112196.py) | [ISC Stork unauthenticated SSE event stream disclosure](docs/cve-2026-112196.md) | Remote |
| [CVE-2026-147791](agent/exploits/cve_2026_147791.py) | [OpenL Studio unauthenticated table-editor EL injection](docs/cve-2026-147791.md) | Remote |
| [CVE-2026-149209](agent/exploits/cve_2026_149209.py) | [KiwiFS /raw file route bypasses configured authentication](docs/cve-2026-149209.md) | Remote |
| [CVE-2026-149771](agent/exploits/cve_2026_149771.py) | [OpenNMS Hawtio console accepts anonymous JMX access](docs/cve-2026-149771.md) | Remote |
| [CVE-2026-150705](agent/exploits/cve_2026_150705.py) | [goshs `?bulk` download bypasses a fail-closed directory ACL](docs/cve-2026-150705.md) | Remote |
| [CVE-2026-150734](agent/exploits/cve_2026_150734.py) | [Pinpoint collector actuator endpoints are exposed without authentication](docs/cve-2026-150734.md) | Remote |
| [CVE-2026-141126](agent/exploits/cve_2026_141126.py) | [Eclipse Hono device registry management API answers without authentication](docs/cve-2026-141126.md) | Remote |
| [CVE-2026-96779](agent/exploits/cve_2026_96779.py) | [NewClaw dashboard session-token signature fallback](docs/cve-2026-96779.md) | Remote |
| [CVE-2026-150650](agent/exploits/cve_2026_82489.py) | openIMIS ReportBro preview arbitrary file read (same flaw as CVE-2026-82489) | Remote |
| [CVE-2026-150702](agent/exploits/cve_2026_150702.py) | [LANserve double-decoded path traversal outside the shared directory](docs/cve-2026-150702.md) | Remote |
| [CVE-2026-150741](agent/exploits/cve_2026_150741.py) | [mcp-tinybird unauthenticated MCP SSE transport exposes the Tinybird tools](docs/cve-2026-150741.md) | Remote |
| [CVE-2026-110683](agent/exploits/cve_2026_110683.py) | [RSVPMaker unauthenticated arbitrary option update through the leftover tmp-rest-diagnose.php script](docs/cve-2026-110683.md) | Remote |
| [CVE-2026-143945](agent/exploits/cve_2026_143945.py) | [Node.js 26.x/27 alpha V8 JSON parser use-after-free (potential exposure)](docs/cve-2026-143945.md) | Remote |
| [CVE-2026-154827](agent/exploits/cve_2026_154827.py) | [Monoscope unauthenticated SQL injection via chart_data_shot query_sql](docs/cve-2026-154827.md) | Remote |
| [CVE-2026-144980](agent/exploits/cve_2026_144980.py) | [Movable Type Data API applies non-superuser account filters, disclosing account state](docs/cve-2026-144980.md) | Remote |

</details>

<details><summary><b>2025 — 108 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2025-0108](agent/exploits/cve_2025_0108.py) | Palo Alto PAN-OS management interface authentication bypass (CVE-2025-0108) | Remote |
| [CVE-2025-0282](agent/exploits/cve_2025_0282.py) | Ivanti Connect Secure Buffer Overflow | Remote |
| [CVE-2025-0674](agent/exploits/cve_2025_0674.py) | Elber ESE DVB-S/S2 Authentication Bypass | Remote |
| [CVE-2025-0890](agent/exploits/cve_2025_0890.py) | Zyxel VMG4325-B10A Default Credentials Leading to RCE | Remote |
| [CVE-2025-1338](agent/exploits/cve_2025_1338.py) | NUUO camera handle_config.php OS command injection (CVE-2025-1338) | Remote |
| [CVE-2025-1974](agent/exploits/cve_2025_1974.py) | Kubernetes ingress-nginx admission controller configuration injection (IngressNightmare, CVE-2025-1974) | Remote |
| [CVE-2025-2221](agent/exploits/cve_2025_2221.py) | WPCOM Member SQL injection (CVE-2025-2221) | Remote |
| [CVE-2025-2505](agent/exploits/wordpress_readme_2026.py) | Age Gate (CVE-2025-2505) | Remote |
| [CVE-2025-2636](agent/exploits/cve_2025_2636.py) | InstaWP Connect <= 0.1.0.85 local file inclusion (CVE-2025-2636) | Remote |
| [CVE-2025-2746](agent/exploits/cve_2025_2746.py) | Kentico Xperience 13 Staging Service authentication bypass (CVE-2025-2746) | Remote |
| [CVE-2025-2747](agent/exploits/cve_2025_2747.py) | Kentico Xperience 13 Staging Service authentication bypass (CVE-2025-2747) | Remote |
| [CVE-2025-3085](agent/exploits/cve_2025_3085.py) | CVE-2025-3085 | Offline inventory |
| [CVE-2025-3248](agent/exploits/cve_2025_3248.py) | Langflow CVE-2025-3248 | Remote |
| [CVE-2025-4008](agent/exploits/cve_2025_4008.py) | Meteobridge <= 6.1 unauthenticated command injection (CVE-2025-4008) | Remote |
| [CVE-2025-4322](agent/exploits/cve_2025_4322.py) | Motors Theme <= 5.6.67 - Unauthenticated Privilege Escalation via Password Update/Account Takeover | Remote |
| [CVE-2025-5777](agent/exploits/cve_2025_5777.py) | NetScaler CVE-2025-5777 | Remote |
| [CVE-2025-6389](agent/exploits/cve_2025_6389.py) | Sneeit Framework <= 8.3 unauthenticated remote code execution via call_user_func (CVE-2025-6389) | Remote |
| [CVE-2025-7659](agent/exploits/cve_2025_7659.py) | GitLab Web IDE CVE-2025-7659 | Offline inventory |
| [CVE-2025-9209](agent/exploits/wordpress_readme_2026.py) | RestroPress – Online Food Ordering System (CVE-2025-9209) | Remote |
| [CVE-2025-10035](agent/exploits/cve_2025_10035.py) | GoAnywhere MFT License Servlet Deserialization Vulnerability | Remote |
| [CVE-2025-11693](agent/exploits/wordpress_readme_2026.py) | Export WP Page to Static HTML & PDF (CVE-2025-11693) | Remote |
| [CVE-2025-11953](agent/exploits/cve_2025_11953.py) | React Native Community CLI Metro open-url command injection (CVE-2025-11953) | Remote |
| [CVE-2025-12480](agent/exploits/cve_2025_12480.py) | Triofox improper access control to admin setup pages (CVE-2025-12480) | Remote |
| [CVE-2025-12536](agent/exploits/wordpress_readme_2026.py) | SureForms – Contact Form, Payment Form & Other Custom Form Builder (CVE-2025-12536) | Remote |
| [CVE-2025-12841](agent/exploits/wordpress_readme_2026.py) | Bookit (CVE-2025-12841) | Remote |
| [CVE-2025-13342](agent/exploits/wordpress_readme_2026.py) | Frontend Admin by DynamiApps (CVE-2025-13342) | Remote |
| [CVE-2025-13390](agent/exploits/wordpress_readme_2026.py) | WP Directory Kit (CVE-2025-13390) | Remote |
| [CVE-2025-13761](agent/exploits/cve_2025_13761.py) | GitLab browser CVE-2025-13761 | Offline inventory |
| [CVE-2025-13773](agent/exploits/wordpress_readme_2026.py) | Print Invoice & Delivery Notes for WooCommerce (CVE-2025-13773) | Remote |
| [CVE-2025-13801](agent/exploits/wordpress_readme_2026.py) | Yoco Payments (CVE-2025-13801) | Remote |
| [CVE-2025-14124](agent/exploits/cve_2025_14124.py) | TLP Team WordPress SQL injection (CVE-2025-14124) | Remote |
| [CVE-2025-14611](agent/exploits/cve_2025_14611.py) | Gladinet CentreStack / Triofox hardcoded cryptoscheme file read (CVE-2025-14611) | Remote |
| [CVE-2025-14733](agent/exploits/cve_2025_14733.py) | WatchGuard Firebox Fireware OS CVE-2025-14733 | Remote |
| [CVE-2025-14847](agent/exploits/cve_2025_14847.py) | MongoDB Server CVE-2025-14847 | Remote |
| [CVE-2025-14917](agent/exploits/cve_2025_14917.py) | CVE-2025-14917 | Offline inventory |
| [CVE-2025-14923](agent/exploits/cve_2025_14923.py) | CVE-2025-14923 | Offline inventory |
| [CVE-2025-14998](agent/exploits/wordpress_readme_2026.py) | Branda (CVE-2025-14998) | Remote |
| [CVE-2025-15403](agent/exploits/wordpress_readme_2026.py) | RegistrationMagic (CVE-2025-15403) | Remote |
| [CVE-2025-20393](agent/exploits/cve_2025_20393.py) | Cisco email quarantine CVE-2025-20393 | Offline inventory |
| [CVE-2025-22457](agent/exploits/cve_2025_22457.py) | Ivanti Stack-based Buffer Overflow | Remote |
| [CVE-2025-23006](agent/exploits/cve_2025_23006.py) | SonicWall SMA1000 / CMS CVE-2025-23006 | Remote |
| [CVE-2025-23016](agent/exploits/cve_2025_23016.py) | FastCGI Integer Overflow Leading to Heap Overflow (CVE-2025-23016) | Remote |
| [CVE-2025-23211](agent/exploits/cve_2025_23211.py) | Tandoor CVE-2025-23211 template injection | Remote |
| [CVE-2025-24514](agent/exploits/cve_2025_24514.py) | Kubernetes ingress-nginx auth-url configuration injection (IngressNightmare, CVE-2025-24514) | Remote |
| [CVE-2025-24893](agent/exploits/cve_2025_24893.py) | XWiki Solr UI CVE-2025-24893 | Remote |
| [CVE-2025-25257](agent/exploits/cve_2025_25257.py) | Fortinet FortiWeb CVE-2025-25257 | Remote |
| [CVE-2025-27223](agent/exploits/cve_2025_27223.py) | TRUfusion Enterprise <= 7.10.4.0 authentication bypass (CVE-2025-27223) | Remote |
| [CVE-2025-27364](agent/exploits/cve_2025_27364.py) | MITRE Caldera Agent Dynamic Compilation RCE | Remote |
| [CVE-2025-28367](agent/exploits/cve_2025_28367.py) | mojoPortal through 2.9.0.1 directory traversal (CVE-2025-28367) | Remote |
| [CVE-2025-29927](agent/exploits/cve_2025_29927.py) | Next.js middleware authorization bypass (CVE-2025-29927) | Remote |
| [CVE-2025-30208](agent/exploits/cve_2025_30208.py) | Vite dev server @fs arbitrary file read (CVE-2025-30208) | Remote |
| [CVE-2025-31125](agent/exploits/cve_2025_31125.py) | Vite development server @fs path traversal file disclosure (CVE-2025-31125) | Remote |
| [CVE-2025-31161](agent/exploits/cve_2025_31161.py) | CrushFTP CVE-2025-31161 | Remote |
| [CVE-2025-31324](agent/exploits/cve_2025_31324.py) | SAP NetWeaver Visual Composer CVE-2025-31324 | Remote |
| [CVE-2025-32432](agent/exploits/cve_2025_32432.py) | Craft CMS CVE-2025-32432 | Remote |
| [CVE-2025-32433](agent/exploits/cve_2025_32433.py) | Erlang/OTP SSH Pre-Auth Command Execution | Remote |
| [CVE-2025-32756](agent/exploits/cve_2025_32756.py) | Fortinet Multiple Products - Stack-Based Overflow (CVE-2025-32756) | Remote |
| [CVE-2025-32966](agent/exploits/cve_2025_32966.py) | DataEase CVE-2025-32966 JDBC code execution | Remote |
| [CVE-2025-34026](agent/exploits/cve_2025_34026.py) | Versa Concerto Spring Boot Actuator authentication bypass (CVE-2025-34026) | Remote |
| [CVE-2025-34030](agent/exploits/cve_2025_34030.py) | sar2html CVE-2025-34030 command injection | Remote |
| [CVE-2025-34035](agent/exploits/cve_2025_34035.py) | EnGenius EnShare usbinteract.cgi root command injection (CVE-2025-34035) | Remote |
| [CVE-2025-34291](agent/exploits/cve_2025_34291.py) | Langflow AI permissive CORS reflection (CVE-2025-34291) | Remote |
| [CVE-2025-37164](agent/exploits/cve_2025_37164.py) | HPE OneView CVE-2025-37164 | Remote |
| [CVE-2025-40551](agent/exploits/cve_2025_40551.py) | SolarWinds Web Help Desk CVE-2025-40551 | Remote |
| [CVE-2025-40552](agent/exploits/cve_2025_40552.py) | SolarWinds Web Help Desk LookAndFeel authentication bypass (CVE-2025-40552) | Remote |
| [CVE-2025-40553](agent/exploits/cve_2025_40553.py) | SolarWinds Web Help Desk unauthenticated deserialization (CVE-2025-40553) | Remote |
| [CVE-2025-40554](agent/exploits/cve_2025_40554.py) | SolarWinds Web Help Desk LoginPref authentication bypass (CVE-2025-40554) | Remote |
| [CVE-2025-47577](agent/exploits/wordpress_readme_2026.py) | TI WooCommerce Wishlist (CVE-2025-47577) | Remote |
| [CVE-2025-47812](agent/exploits/cve_2025_47812.py) | Wing FTP Server CVE-2025-47812 | Remote |
| [CVE-2025-47813](agent/exploits/cve_2025_47813.py) | Wing FTP Server overlong-UID path disclosure (CVE-2025-47813) | Remote |
| [CVE-2025-48281](agent/exploits/wordpress_readme_2026.py) | MyStyle Custom Product Designer (CVE-2025-48281) | Remote |
| [CVE-2025-48827](agent/exploits/cve_2025_48827.py) | vBulletin Unauthenticated RCE via ajax/api/ad/replaceAdTemplate (CVE-2025-48827) | Remote |
| [CVE-2025-48828](agent/exploits/cve_2025_48827.py) | vBulletin Unauthenticated RCE via ajax/api/ad/replaceAdTemplate (CVE-2025-48827) | Remote |
| [CVE-2025-49132](agent/exploits/cve_2025_49132.py) | Pterodactyl Panel locale LFI to configuration disclosure (CVE-2025-49132) | Remote |
| [CVE-2025-49596](agent/exploits/cve_2025_49596.py) | MCP Inspector < 0.14.1 unauthenticated remote code execution via the stdio proxy (CVE-2025-49596) | Remote |
| [CVE-2025-49706](agent/exploits/cve_2025_49706.py) | Microsoft SharePoint ToolPane authentication bypass (CVE-2025-49706) | Remote |
| [CVE-2025-52691](agent/exploits/cve_2025_52691.py) | SmarterTools SmarterMail CVE-2025-52691 | Remote |
| [CVE-2025-52694](agent/exploits/cve_2025_52694.py) | Advantech WISE-IoTSuite SQL injection (CVE-2025-52694) | Remote |
| [CVE-2025-53521](agent/exploits/cve_2025_53521.py) | F5 BIG-IP APM CVE-2025-53521 | Remote |
| [CVE-2025-53770](agent/exploits/cve_2025_53770.py) | SharePoint Server CVE-2025-53770 | Remote |
| [CVE-2025-54253](agent/exploits/cve_2025_54253.py) | Adobe Experience Manager Forms on JEE CVE-2025-54253 | Remote |
| [CVE-2025-54309](agent/exploits/cve_2025_54309.py) | CrushFTP CVE-2025-54309 | Remote |
| [CVE-2025-54531](agent/exploits/cve_2025_54531.py) | Windows plugin-unpacking assessment for TeamCity CVE-2025-54531 | Offline inventory |
| [CVE-2025-54988](agent/exploits/cve_2025_54988.py) | Apache Tika CVE-2025-54988 PDF/XFA XXE | Remote |
| [CVE-2025-55150](agent/exploits/cve_2025_55150.py) | Stirling-PDF CVE-2025-55150 HTML conversion SSRF | Remote |
| [CVE-2025-55182](agent/exploits/cve_2025_55182.py) | Meta React Server Components CVE-2025-55182 | Remote + inventory |
| [CVE-2025-55184](agent/exploits/cve_2025_55184.py) | React Server Components denial of service / source exposure (CVE-2025-55184) | Remote |
| [CVE-2025-57819](agent/exploits/cve_2025_57819.py) | Sangoma FreePBX endpoint CVE-2025-57819 | Remote |
| [CVE-2025-58360](agent/exploits/cve_2025_58360.py) | GeoServer SLD XML External Entity injection (CVE-2025-58360) | Remote |
| [CVE-2025-59287](agent/exploits/cve_2025_59287.py) | Microsoft Windows WSUS CVE-2025-59287 | Remote |
| [CVE-2025-59528](agent/exploits/cve_2025_59528.py) | Flowise CVE-2025-59528 CustomMCP RCE | Remote |
| [CVE-2025-59718](agent/exploits/cve_2025_59718.py) | Fortinet CVE-2025-59718 FortiCloud SSO | Remote |
| [CVE-2025-60188](agent/exploits/cve_2025_60188.py) | Atarim Visual Collaboration unauthenticated data exposure (CVE-2025-60188) | Remote |
| [CVE-2025-61757](agent/exploits/cve_2025_61757.py) | Oracle Identity Manager CVE-2025-61757 | Remote |
| [CVE-2025-61882](agent/exploits/cve_2025_61882.py) | Oracle E-Business Suite CVE-2025-61882 | Remote |
| [CVE-2025-62168](agent/exploits/cve_2025_62168.py) | Squid CVE-2025-62168 authentication credential disclosure | Remote |
| [CVE-2025-62581](agent/exploits/cve_2025_62581.py) | CVE-2025-62581 | Offline inventory |
| [CVE-2025-62582](agent/exploits/cve_2025_62582.py) | CVE-2025-62582 | Offline inventory |
| [CVE-2025-62593](agent/exploits/cve_2025_62593.py) | Ray CVE-2025-62593 browser DNS-rebinding RCE | Remote |
| [CVE-2025-64155](agent/exploits/cve_2025_64155.py) | assessment of FortiSIEM phMonitor; no remote probe | Offline inventory |
| [CVE-2025-64446](agent/exploits/cve_2025_64446.py) | Fortinet FortiWeb CVE-2025-64446 | Remote |
| [CVE-2025-66516](agent/exploits/cve_2025_66516.py) | Apache Tika XFA XML external entity injection (CVE-2025-66516) | Remote |
| [CVE-2025-67303](agent/exploits/cve_2025_67303.py) | ComfyUI-Manager CVE-2025-67303 configuration integrity | Remote |
| [CVE-2025-68645](agent/exploits/cve_2025_68645.py) | Zimbra Collaboration servlet-include local file inclusion (CVE-2025-68645) | Remote |
| [CVE-2025-69258](agent/exploits/cve_2025_69258.py) | CVE-2025-69258 | Offline inventory |
| [CVE-2025-69411](agent/exploits/wordpress_readme_2026.py) | ionCube tester plus (CVE-2025-69411) | Remote |
| [CVE-2025-71334](agent/exploits/cve_2025_71334.py) | Flowise CVE-2025-71334 storage path traversal | Remote |
| [CVE-2025-71458](agent/exploits/cve_2025_71458.py) | FTS3 Web Monitoring unauthenticated SQL injection in /linkinfo (CVE-2025-71458) | Remote |

</details>

<details><summary><b>2024 — 105 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2024-0012](agent/exploits/cve_2024_0012.py) | PAN-OS management interface authentication bypass (CVE-2024-0012) | Remote |
| [CVE-2024-0692](agent/exploits/cve_2024_0692.py) | SolarWinds Security Event Manager unauthenticated remote code execution | Remote |
| [CVE-2024-2194](agent/exploits/cve_2024_2194.py) | WP Statistics Unauthenticated Stored Cross-Site Scripting | Remote |
| [CVE-2024-2879](agent/exploits/cve_2024_2879.py) | LayerSlider 7.9.11 - 7.10.0 - Unauthenticated SQL Injection | Remote |
| [CVE-2024-3273](agent/exploits/cve_2024_3273.py) | D-Link Multiple NAS Devices Command Injection Vulnerability | Remote |
| [CVE-2024-3408](agent/exploits/cve_2024_3408.py) | D-Tale CVE-2024-3408 authentication bypass/RCE | Remote |
| [CVE-2024-3495](agent/exploits/cve_2024_3495.py) | WordPress Country State City Dropdown CF7 SQL injection (CVE-2024-3495) | Remote |
| [CVE-2024-3596](agent/exploits/cve_2024_3596.py) | PAN-OS BlastRADIUS owner inventory; no authentication probes | Offline inventory |
| [CVE-2024-4040](agent/exploits/cve_2024_4040.py) | Unauthenticated arbitrary file read and remote code execution in CrushFTP | Remote |
| [CVE-2024-4439](agent/exploits/cve_2024_4439.py) | Unauthenticated Stored Cross-Site Scripting Vulnerability in WordPress Core | Remote |
| [CVE-2024-4577](agent/exploits/cve_2024_4577.py) | PHP-CGI argument injection remote code execution (CVE-2024-4577) | Remote |
| [CVE-2024-5057](agent/exploits/wordpress_readme_2026.py) | Easy Digital Downloads (CVE-2024-5057) | Remote |
| [CVE-2024-5315](agent/exploits/cve_2024_5315.py) | Dolibarr ERP-CRM 9.0.1 - SQL Injection | Remote |
| [CVE-2024-5333](agent/exploits/wordpress_readme_2026.py) | The Events Calendar (CVE-2024-5333) | Remote |
| [CVE-2024-6235](agent/exploits/cve_2024_6235.py) | NetScaler Console sensitive information disclosure (CVE-2024-6235) | Remote |
| [CVE-2024-6385](agent/exploits/cve_2024_6385.py) | GitLab Authentication Bypass Vulnerability. | Remote |
| [CVE-2024-6386](agent/exploits/cve_2024_6386.py) | WPML Multilingual CMS Authenticated Contributor+ Remote Code Execution (RCE) via Twig Server-Side Template Injection (SSTI) | Remote |
| [CVE-2024-6387](agent/exploits/cve_2024_6387.py) | OpenSSH Remote Code Execution Vulnerability | Remote |
| [CVE-2024-6633](agent/exploits/cve_2024_6633.py) | Default Credentials in Fortra FileCatalyst Workflow HSQLDB | Remote |
| [CVE-2024-6745](agent/exploits/cve_2024_6745.py) | SQL Injection in Simple Ticket Booking | Remote |
| [CVE-2024-6782](agent/exploits/cve_2024_6782.py) | Calibre <= 7.14.0 unauthenticated remote code execution via the content server cdb template (CVE-2024-6782) | Remote |
| [CVE-2024-6911](agent/exploits/cve_2024_6911.py) | PerkinElmer ProcessPlus path traversal (CVE-2024-6911) | Remote |
| [CVE-2024-7029](agent/exploits/cve_2024_7029.py) | AVTECH IP camera Devices Command Injection Vulnerability | Remote |
| [CVE-2024-7120](agent/exploits/cve_2024_7120.py) | Command Injection in RAISECOM Gateway Devices | Remote |
| [CVE-2024-7589](agent/exploits/cve_2024_7589.py) | OpenSSH Pre-Authentication Async Signal Safety Issue | Remote |
| [CVE-2024-8522](agent/exploits/cve_2024_8522.py) | Unauthenticated SQL Injection Vulnerability in LearnPress Plugin | Remote |
| [CVE-2024-8672](agent/exploits/cve_2024_8672.py) | Widget Options Plugin <= 4.0.7 - Authenticated Remote Code Execution | Remote |
| [CVE-2024-8956](agent/exploits/cve_2024_8956.py) | ValueHD PTZ Camera Authentication Bypass | Remote |
| [CVE-2024-8957](agent/exploits/cve_2024_8957.py) | ValueHD PTZ Camera Command Injection | Remote |
| [CVE-2024-8963](agent/exploits/cve_2024_8963.py) | Ivanti Cloud Services Appliance path traversal (CVE-2024-8963) | Remote |
| [CVE-2024-9164](agent/exploits/cve_2024_9164.py) | Gitlab Run pipelines on arbitrary branches. | Remote |
| [CVE-2024-9465](agent/exploits/cve_2024_9465.py) | Palo Alto Expedition SQL injection (CVE-2024-9465) | Remote |
| [CVE-2024-9487](agent/exploits/cve_2024_9487.py) | GITHUB ENTERPRISE SERVER AUTHENTICATION BYPASS | Remote |
| [CVE-2024-9537](agent/exploits/cve_2024_9537.py) | ScienceLogic SL1 CVE-2024-9537 | Offline inventory |
| [CVE-2024-9634](agent/exploits/cve_2024_9634.py) | PHP Object Injection Vulnerability in GiveWP Plugin | Remote |
| [CVE-2024-9643](agent/exploits/cve_2024_9643.py) | Four-Faith router hard-coded default credentials (CVE-2024-9643) | Remote |
| [CVE-2024-10542](agent/exploits/cve_2024_10542.py) | CleanTalk Plugin Arbitrary Plugin Installation (Via Reverse DNS Spoofing) | Remote |
| [CVE-2024-10781](agent/exploits/cve_2024_10781.py) | CleanTalk Unauthorized Arbitrary Plugin Installation | Remote |
| [CVE-2024-10905](agent/exploits/cve_2024_10905.py) | SailPoint IdentityIQ Static File Exposure | Remote |
| [CVE-2024-11205](agent/exploits/cve_2024_11205.py) | WPForms Lite Plugin 1.8.4 - 1.9.2.1 - Missing Authorization to Authenticated (Subscriber+) Payment Refund and Subscription Cancellation | Remote |
| [CVE-2024-11639](agent/exploits/cve_2024_11639.py) | Authentication Bypass in Ivanti CSA Admin Console | Remote |
| [CVE-2024-11667](agent/exploits/cve_2024_11667.py) | Zyxel ATP/USG FLEX/USG FLEX 50(W)/USG20(W)-VPN UP TO 5.38 URL PATH TRAVERSAL | Remote |
| [CVE-2024-11972](agent/exploits/cve_2024_11972.py) | Hunk Companion Plugin Unauthenticated Arbitrary Plugin Installation | Remote |
| [CVE-2024-12084](agent/exploits/cve_2024_12084.py) | Rsync Heap Buffer Overflow | Remote |
| [CVE-2024-12209](agent/exploits/cve_2024_12209.py) | WP Umbrella plugin local file inclusion (CVE-2024-12209) | Remote |
| [CVE-2024-20419](agent/exploits/cve_2024_20419.py) | Account Takeover in Cisco Smart Software Manager On-Prem | Remote |
| [CVE-2024-20767](agent/exploits/cve_2024_20767.py) | Adobe ColdFusion improper access control arbitrary file read (CVE-2024-20767) | Remote |
| [CVE-2024-21287](agent/exploits/cve_2024_21287.py) | Oracle Agile PLM Framework Remote File Disclosure | Remote |
| [CVE-2024-21591](agent/exploits/cve_2024_21591.py) | Junos J-Web CVE-2024-21591 | Offline inventory |
| [CVE-2024-21733](agent/exploits/cve_2024_21733.py) | Apache Tomcat HTTP Request Smuggling (Client- Side Desync) | Remote |
| [CVE-2024-21762](agent/exploits/cve_2024_21762.py) | Fortinet FortiOS Out-of-Bound Write SSL VPN Vulnerability | Remote |
| [CVE-2024-23113](agent/exploits/cve_2024_23113.py) | Critical Fortinet Format String Vulnerability | Remote |
| [CVE-2024-23334](agent/exploits/cve_2024_23334.py) | AIOHTTP Path Traversal | Remote |
| [CVE-2024-24882](agent/exploits/wordpress_readme_2026.py) | Masteriyo LMS (CVE-2024-24882) | Remote |
| [CVE-2024-27198](agent/exploits/cve_2024_27198.py) | JetBrains TeamCity before 2023.11.4 authentication bypass allowing to perform admin actions | Remote |
| [CVE-2024-27199](agent/exploits/cve_2024_27199.py) | JetBrains TeamCity path-traversal authentication bypass (CVE-2024-27199) | Remote |
| [CVE-2024-27497](agent/exploits/cve_2024_27497.py) | Linksys E2000 1.0.06 authentication bypass | Remote |
| [CVE-2024-28890](agent/exploits/cve_2024_28890.py) | Forminator plugin flaw in WordPress sites | Remote |
| [CVE-2024-28986](agent/exploits/cve_2024_28986.py) | SolarWinds Web Help Desk 12.8.3 - Java Deserialization RCE | Remote |
| [CVE-2024-28987](agent/exploits/cve_2024_28987.py) | SolarWinds Web Help Desk hardcoded credential (CVE-2024-28987) | Remote |
| [CVE-2024-29269](agent/exploits/cve_2024_29269.py) | Telesquare TLR-2005KSH Unauthorized Remote Command Execution Vulnerability | Remote |
| [CVE-2024-30502](agent/exploits/wordpress_readme_2026.py) | WP Travel Engine (CVE-2024-30502) | Remote |
| [CVE-2024-32113](agent/exploits/cve_2024_32113.py) | Apache OFBiz before 18.12.13 unauthenticated directory traversal to ProgramExport (CVE-2024-32113) | Remote |
| [CVE-2024-32114](agent/exploits/cve_2024_32114.py) | Apache ActiveMQ 6.x before 6.1.2 unauthenticated Jolokia API (CVE-2024-32114) | Remote |
| [CVE-2024-33544](agent/exploits/cve_2024_33544.py) | Unauthenticated SQL Injection Vulnerability in WZone Plugin | Remote |
| [CVE-2024-34470](agent/exploits/cve_2024_34470.py) | HSC MAILINSPECTOR PATH TRAVERSAL | Remote |
| [CVE-2024-36104](agent/exploits/cve_2024_36104.py) | Apache OFBiz before 18.12.14 unauthenticated directory traversal to ProgramExport (CVE-2024-36104) | Remote |
| [CVE-2024-37383](agent/exploits/cve_2024_37383.py) | XSS via SVG Animate Attributes in Roundcube Webmail | Remote |
| [CVE-2024-38077](agent/exploits/cve_2024_38077.py) | Windows Remote Desktop Licensing Service RCE | Remote |
| [CVE-2024-38475](agent/exploits/cve_2024_38475.py) | SonicWall SMA100 pre-authentication arbitrary file read (CVE-2024-38475) | Remote |
| [CVE-2024-38773](agent/exploits/wordpress_readme_2026.py) | FormLift for Infusionsoft Web Forms (CVE-2024-38773) | Remote |
| [CVE-2024-38856](agent/exploits/cve_2024_38856.py) | Apache OFBiz through 18.12.14 improper authorization to ProgramExport (CVE-2024-38856) | Remote |
| [CVE-2024-39717](agent/exploits/cve_2024_39717.py) | Versa Director Dangerous File Type Upload Vulnerability | Remote |
| [CVE-2024-40711](agent/exploits/cve_2024_40711.py) | Veeam Backup & Replication Remote Code Execution Vulnerability | Remote |
| [CVE-2024-40725](agent/exploits/cve_2024_40725.py) | Source Code Disclosure in Apache HTTP Server | Remote |
| [CVE-2024-40766](agent/exploits/cve_2024_40766.py) | SonicWall SonicOS Improper Access Control Vulnerability | Remote |
| [CVE-2024-41713](agent/exploits/cve_2024_41713.py) | Mitel MiCollab NuPoint path traversal authentication bypass (CVE-2024-41713) | Remote |
| [CVE-2024-42450](agent/exploits/cve_2024_42450.py) | Versa Director Database exposure | Remote |
| [CVE-2024-42509](agent/exploits/cve_2024_42509.py) | Unauthenticated Command Injection Vulnerability in HPE Aruba Networking Access Points | Remote |
| [CVE-2024-43044](agent/exploits/cve_2024_43044.py) | JENKINS ARBITRARY FILE READ TO RCE | Remote |
| [CVE-2024-43144](agent/exploits/wordpress_readme_2026.py) | Cost Calculator Builder (CVE-2024-43144) | Remote |
| [CVE-2024-43399](agent/exploits/cve_2024_43399.py) | Mobile Security Framework (MobSF) Zip Slip | Remote |
| [CVE-2024-45409](agent/exploits/cve_2024_45409.py) | GitLab SAML Authentication Bypass Vulnerability. | Remote |
| [CVE-2024-46938](agent/exploits/cve_2024_46938.py) | Sitecore Experience Platform XAML path leak (CVE-2024-46938) | Remote |
| [CVE-2024-47374](agent/exploits/cve_2024_47374.py) | Stored Cross-Site Scripting (XSS) Vulnerability in LiteSpeed Cache for WordPress | Remote |
| [CVE-2024-47533](agent/exploits/cve_2024_47533.py) | Cobbler XMLRPC Interface Authentication Bypass | Remote |
| [CVE-2024-47575](agent/exploits/cve_2024_47575.py) | Missing Authentication for critical function in FortiManager | Remote |
| [CVE-2024-48248](agent/exploits/cve_2024_48248.py) | NAKIVO Backup & Replication unauthenticated arbitrary file read (CVE-2024-48248) | Remote |
| [CVE-2024-50340](agent/exploits/cve_2024_50340.py) | symfony/runtime argument-injection profiler exposure (CVE-2024-50340) | Remote |
| [CVE-2024-50379](agent/exploits/cve_2024_50379.py) | Apache Tomcat Race Condition Remote Code Execution | Remote |
| [CVE-2024-50550](agent/exploits/cve_2024_50550.py) | LiteSpeed Cache Vulnerability Allowing privilege escalation | Remote |
| [CVE-2024-50603](agent/exploits/cve_2024_50603.py) | Aviatrix Controller unauthenticated OS command injection (CVE-2024-50603) | Remote |
| [CVE-2024-50623](agent/exploits/cve_2024_50623.py) | Cleo Harmony, VLTrader, and LexiCom - Unrestricted File Upload and Download Leading to Remote Code Execution | Remote |
| [CVE-2024-51378](agent/exploits/cve_2024_51378.py) | CYBERPANEL RCE | Remote |
| [CVE-2024-51479](agent/exploits/cve_2024_51479.py) | Next.js Authorization Bypass via Middleware | Remote |
| [CVE-2024-51567](agent/exploits/cve_2024_51567.py) | CyberPanel <= 2.3.6 pre-auth command injection (CVE-2024-51567) | Remote |
| [CVE-2024-52875](agent/exploits/cve_2024_52875.py) | GFI Kerio Control CRLF injection / HTTP response splitting (CVE-2024-52875) | Remote |
| [CVE-2024-53298](agent/exploits/cve_2024_53298.py) | CVE-2024-53298 | Offline inventory |
| [CVE-2024-53704](agent/exploits/cve_2024_53704.py) | SonicWall SSLVPN Authentication Bypass | Remote |
| [CVE-2024-54134](agent/exploits/cve_2024_54134.py) | MALICIOUS PACKAGES FOUND IN COMPROMISED @SOLANA/WEB3.JS LIBRARY | Remote |
| [CVE-2024-55591](agent/exploits/cve_2024_55591.py) | Fortinet FortiOS Authentication Bypass | Remote |
| [CVE-2024-55956](agent/exploits/cve_2024_55956.py) | Cleo Harmony, VLTrader, and LexiCom - Arbitrary Command Execution via Autorun Directory | Remote |
| [CVE-2024-56145](agent/exploits/cve_2024_56145.py) | Craft CMS template-path manipulation RCE (CVE-2024-56145) | Remote |
| [CVE-2024-57726](agent/exploits/cve_2024_57726.py) | SimpleHelp CVE-2024-57726 technician privilege escalation | Remote |
| [CVE-2024-57727](agent/exploits/cve_2024_57727.py) | SimpleHelp unauthenticated path traversal file disclosure (CVE-2024-57727) | Remote |

</details>

<details><summary><b>2023 — 34 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2023-1389](agent/exploits/cve_2023_1389.py) | Remote Code Execution in TP-Link AX21. | Remote |
| [CVE-2023-3452](agent/exploits/wordpress_readme_2026.py) | Canto (CVE-2023-3452) | Remote |
| [CVE-2023-4966](agent/exploits/cve_2023_4966.py) | Citrix NetScaler ADC/Gateway sensitive memory disclosure (Citrix Bleed, CVE-2023-4966) | Remote |
| [CVE-2023-5204](agent/exploits/wordpress_readme_2026.py) | AI ChatBot (WPBot) (CVE-2023-5204) | Remote |
| [CVE-2023-6825](agent/exploits/wordpress_readme_2026.py) | File Manager (free edition) (CVE-2023-6825) | Remote |
| [CVE-2023-6895](agent/exploits/cve_2023_6895.py) | Hikvision Intercom Broadcasting System ping.php command injection (CVE-2023-6895) | Remote |
| [CVE-2023-22518](agent/exploits/cve_2023_22518.py) | Improper Authorization Vulnerability In Confluence Data Center and Server | Remote |
| [CVE-2023-24000](agent/exploits/wordpress_readme_2026.py) | GamiPress (CVE-2023-24000) | Remote |
| [CVE-2023-25135](agent/exploits/cve_2023_25135.py) | vBulletin before 5.6.9 PL1 pre-authentication deserialization RCE (CVE-2023-25135) | Remote |
| [CVE-2023-25157](agent/exploits/cve_2023_25157.py) | GeoServer OGC Filter / CQL SQL injection (CVE-2023-25157) | Remote |
| [CVE-2023-25280](agent/exploits/cve_2023_25280.py) | Command Injection in D-Link DIR820LA1 | Remote |
| [CVE-2023-26347](agent/exploits/cve_2023_26347.py) | Adobe ColdFusion admin access-control bypass (CVE-2023-26347) | Remote |
| [CVE-2023-27032](agent/exploits/cve_2023_27032.py) | PrestaShop Advanced Popup Creator SQL injection (CVE-2023-27032) | Remote |
| [CVE-2023-27638](agent/exploits/cve_2023_27638.py) | PrestaShop tshirtecommerce module SQL injection (CVE-2023-27638) | Remote |
| [CVE-2023-27997](agent/exploits/cve_2023_27997.py) | A heap-based buffer overflow vulnerability in FortiOS. | Remote |
| [CVE-2023-28461](agent/exploits/cve_2023_28461.py) | Array Networks Array AG Series and vxAG Remote Code Execution Vulnerability | Remote |
| [CVE-2023-29357](agent/exploits/cve_2023_29357.py) | Microsoft SharePoint Server JWT authentication bypass (CVE-2023-29357) | Remote |
| [CVE-2023-34990](agent/exploits/cve_2023_34990.py) | FortiWLM Directory Traversal | Remote |
| [CVE-2023-35078](agent/exploits/cve_2023_35078.py) | Ivanti EPMM (MobileIron Core) <=11.10 unauthenticated API access (CVE-2023-35078) | Remote |
| [CVE-2023-36845](agent/exploits/cve_2023_36845.py) | Juniper Junos OS EX Series and SRX Series PHP External Variable Modification Vulnerability | Remote |
| [CVE-2023-41892](agent/exploits/cve_2023_41892.py) | Craft CMS before 4.4.15 unauthenticated remote code execution (CVE-2023-41892) | Remote |
| [CVE-2023-42282](agent/exploits/cve_2023_42282.py) | assessment of node-ip CVE-2023-42282 without SSRF probes | Offline inventory |
| [CVE-2023-43770](agent/exploits/cve_2023_43770.py) | Roundcube Webmail Persistent Cross-Site Scripting (XSS) Vulnerability | Remote |
| [CVE-2023-45727](agent/exploits/cve_2023_45727.py) | Proself Enterprise/Standard XXE Vulnerability | Remote |
| [CVE-2023-46805](agent/exploits/cve_2023_46805.py) | Ivanti Connect Secure authentication bypass (CVE-2023-46805) | Remote |
| [CVE-2023-48788](agent/exploits/cve_2023_48788.py) | Fortinet FortiClient EMS SQL Injection Vulnerability | Remote |
| [CVE-2023-49103](agent/exploits/cve_2023_49103.py) | ownCloud graphapi phpinfo disclosure (CVE-2023-49103) | Remote |
| [CVE-2023-49105](agent/exploits/cve_2023_49105.py) | ownCloud CVE-2023-49105 | Remote |
| [CVE-2023-49897](agent/exploits/cve_2023_49897.py) | FXC wireless LAN routers "AE1021PE" and "AE1021" vulnerable to OS command injection. | Remote |
| [CVE-2023-50839](agent/exploits/wordpress_readme_2026.py) | JS Help Desk (CVE-2023-50839) | Remote |
| [CVE-2023-50969](agent/exploits/cve_2023_50969.py) | Imperva SecureSphere WAF Bypass for POST Data Inspection Rules | Remote |
| [CVE-2023-54391](agent/exploits/cve_2023_54391.py) | Proxmox VE authentication bypass via TFA challenge (CVE-2023-54391) | Remote |
| [CVE-2023-54419](agent/exploits/cve_2023_54419.py) | [nginxWebUI deployment version](docs/nginxwebui-2023-54419.md) | Offline inventory |
| [CVE-2023-54427](agent/exploits/cve_2023_54427.py) | [One API default root credentials](docs/cve-2023-54427.md) | Remote |

</details>

<details><summary><b>2022 — 14 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2022-1453](agent/exploits/wordpress_readme_2026.py) | RSVPMaker (CVE-2022-1453) | Remote |
| [CVE-2022-21445](agent/exploits/cve_2022_21445.py) | Oracle Application Development Framework (ADF) Remote Code Execution Vulnerability | Remote |
| [CVE-2022-22965](agent/exploits/cve_2022_22965.py) | Spring4Shell potential package exposure; runtime prerequisites unconfirmed | Remote SBOM / offline inventory |
| [CVE-2022-24223](agent/exploits/cve_2022_24223.py) | Atom CMS v2.0 SQL injection in admin login (CVE-2022-24223) | Remote |
| [CVE-2022-24331](agent/exploits/cve_2022_24331.py) | native GitLab authentication assessment for TeamCity CVE-2022-24331 | Offline inventory |
| [CVE-2022-24816](agent/exploits/cve_2022_24816.py) | GeoServer WPS Remote Code Execution | Remote |
| [CVE-2022-26318](agent/exploits/cve_2022_26318.py) | WatchGuard Firebox and XTM Appliances Arbitrary Code Execution | Remote |
| [CVE-2022-36883](agent/exploits/cve_2022_36883.py) | Jenkins Git plugin <=4.11.3 missing authorization on notifyCommit (CVE-2022-36883) | Remote |
| [CVE-2022-37601](agent/exploits/cve_2022_37601.py) | assessment of loader-utils CVE-2022-37601, without target I/O | Offline inventory |
| [CVE-2022-42889](agent/exploits/cve_2022_42889.py) | Text4Shell potential package exposure; interpolation path unconfirmed | Remote SBOM / offline inventory |
| [CVE-2022-43939](agent/exploits/cve_2022_43939.py) | Pentaho BA Server non-canonical URL authorization bypass (CVE-2022-43939) | Remote |
| [CVE-2022-44588](agent/exploits/wordpress_readme_2026.py) | Cryptocurrency Widgets Pack (CVE-2022-44588) | Remote |
| [CVE-2022-44727](agent/exploits/cve_2022_44727.py) | PrestaShop lgcookieslaw SQL injection via the __lglaw/lgcookieslaw cookie (CVE-2022-44727) | Remote |
| [CVE-2022-47945](agent/exploits/cve_2022_47945.py) | ThinkPHP before 6.0.14 local file inclusion via lang parameter (CVE-2022-47945) | Remote |

</details>

<details><summary><b>2021 — 14 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2021-21311](agent/exploits/cve_2021_21311.py) | Adminer before 4.7.9 server-side request forgery (CVE-2021-21311) | Remote |
| [CVE-2021-22941](agent/exploits/cve_2021_22941.py) | Improper Access Control in Citrix ShareFile storage zones controller. | Remote |
| [CVE-2021-24139](agent/exploits/wordpress_readme_2026.py) | Photo Gallery by 10Web (CVE-2021-24139) | Remote |
| [CVE-2021-26086](agent/exploits/cve_2021_26086.py) | Atlassian Jira limited file read via /WEB-INF/web.xml (CVE-2021-26086) | Remote |
| [CVE-2021-29442](agent/exploits/cve_2021_29442.py) | Nacos before 1.4.1 unauthenticated Derby SQL access (CVE-2021-29442) | Remote |
| [CVE-2021-31316](agent/exploits/cve_2021_31316.py) | CentOS Web Panel unauthenticated SQL injection via idsession (CVE-2021-31316) | Remote |
| [CVE-2021-31914](agent/exploits/cve_2021_31914.py) | server-release and Windows assessment for TeamCity CVE-2021-31914 | Offline inventory |
| [CVE-2021-32648](agent/exploits/cve_2021_32648.py) | October CMS password recovery vulnerability: CVE-2021-32648 | Remote |
| [CVE-2021-33044](agent/exploits/cve_2021_33044.py) | Dahua IPC/VTH/VTO devices auth bypass | Remote |
| [CVE-2021-33045](agent/exploits/cve_2021_33045.py) | Dahua devices authentication bypass via loopback login (CVE-2021-33045) | Remote |
| [CVE-2021-40655](agent/exploits/cve_2021_40655.py) | Information disclosure issue exists in D-LINK-DIR-605 B2 | Remote |
| [CVE-2021-43798](agent/exploits/cve_2021_43798.py) | Grafana plugin static-file path traversal arbitrary file read (CVE-2021-43798) | Remote |
| [CVE-2021-44228](agent/exploits/cve_2021_44228.py) | Log4Shell potential log4j-core package exposure; logging path unconfirmed | Remote SBOM / offline inventory |
| [CVE-2021-45328](agent/exploits/cve_2021_45328.py) | Gitea CVE-2021-45328 POTENTIAL EXPOSURE | Remote |

</details>

<details><summary><b>2020 — 6 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2020-1992](agent/exploits/cve_2020_1992.py) | PAN-OS Varrcvr assessment; no remote daemon probe | Offline inventory |
| [CVE-2020-2551](agent/exploits/cve_2020_2551.py) | Unauthenticated RCE In Oracle WebLogic | Remote |
| [CVE-2020-2555](agent/exploits/cve_2020_2555.py) | Oracle WebLogic Server - T3 Deserialization Remote Code Execution (CVE-2020-2555) | Remote |
| [CVE-2020-14644](agent/exploits/cve_2020_14644.py) | WebLogic Remote Command Execution Vulnerability | Remote |
| [CVE-2020-15415](agent/exploits/cve_2020_15415.py) | Remote Command Execution in DrayTek Vigor Routers | Remote |
| [CVE-2020-15175](agent/exploits/cve_2020_15175.py) | [GLPI unauthenticated path traversal in pluginimage.send.php](docs/cve-2020-15175.md) | Remote |

</details>

<details><summary><b>2019 — 10 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2019-5418](agent/exploits/cve_2019_5418.py) | Ruby on Rails file content disclosure via Accept header (CVE-2019-5418) | Remote |
| [CVE-2019-7193](agent/exploits/cve_2019_7193.py) | QNAP QTS Improper Input Validation Vulnerability | Remote |
| [CVE-2019-9874](agent/exploits/cve_2019_9874.py) | Sitecore Anti-CSRF Unauthenticated Deserialization | Remote |
| [CVE-2019-9880](agent/exploits/cve_2019_9880.py) | WPGraphQL 0.2.3 unauthenticated WordPress user information disclosure (CVE-2019-9880) | Remote |
| [CVE-2019-12989](agent/exploits/cve_2019_12989.py) | Security Vulnerabilities in Citrix CVE-2019-12989 and CVE-2019-12991 | Remote |
| [CVE-2019-12991](agent/exploits/cve_2019_12989.py) | Security Vulnerabilities in Citrix CVE-2019-12989 and CVE-2019-12991 | Remote |
| [CVE-2019-14793](agent/exploits/wordpress_readme_2026.py) | Meta Box (CVE-2019-14793) | Remote |
| [CVE-2019-16278](agent/exploits/cve_2019_16278.py) | NOSTROMO NHTTPD DIRECTORY TRAVERSAL VULNERABILITY | Remote |
| [CVE-2019-19006](agent/exploits/cve_2019_19006.py) | framework-module inventory for FreePBX CVE-2019-19006 | Offline inventory |
| [CVE-2019-19781](agent/exploits/cve_2019_19781.py) | Citrix ADC and Gateway unauthenticated directory traversal (CVE-2019-19781) | Remote |

</details>

<details><summary><b>2018 — 11 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2018-6789](agent/exploits/cve_2018_6789.py) | Exim < 4.90.1 - Remote Code Execution (base64d one-byte overflow) | Remote |
| [CVE-2018-7841](agent/exploits/cve_2018_7841.py) | Schneider Electric U.motion Builder SQL Injection Vulnerability | Remote |
| [CVE-2018-10561](agent/exploits/cve_2018_10561.py) | Dasan GPON Routers Command Injection Vulnerability. | Remote |
| [CVE-2018-10562](agent/exploits/cve_2018_10561.py) | Dasan GPON Routers Command Injection Vulnerability. | Remote |
| [CVE-2018-13382](agent/exploits/cve_2018_13382.py) | An Improper Authorization vulnerability in Fortinet FortiOS: CVE-2018-13382 | Remote |
| [CVE-2018-14558](agent/exploits/cve_2018_14558.py) | Tenda AC7, AC9, and AC10 Routers Command Injection Vulnerability. | Remote |
| [CVE-2018-14667](agent/exploits/cve_2018_14667.py) | Red Hat JBoss RichFaces Framework Expression Language Injection Vulnerability | Remote |
| [CVE-2018-14933](agent/exploits/cve_2018_14933.py) | Remote Command Execution in NUUO NVRmini devices | Remote |
| [CVE-2018-15133](agent/exploits/cve_2018_15133.py) | PHP Laravel Framework 5.5.40 / 5.6.x < 5.6.30 - token Unserialize Remote Command Execution | Remote |
| [CVE-2018-17254](agent/exploits/cve_2018_17254.py) | Joomla! JCK Editor 6.4.4 SQL injection (CVE-2018-17254) | Remote |
| [CVE-2018-19410](agent/exploits/cve_2018_19410.py) | PRTG Network Monitor Authentication Bypass & Local File Inclusion | Remote |

</details>

<details><summary><b>2017 — 6 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2017-0147](agent/exploits/cve_2017_0148.py) | Microsoft Windows SMBv1 - Remote Code Execution (MS17-010 / EternalBlue) | Remote |
| [CVE-2017-0148](agent/exploits/cve_2017_0148.py) | Microsoft Windows SMBv1 - Remote Code Execution (MS17-010 / EternalBlue) | Remote |
| [CVE-2017-3066](agent/exploits/cve_2017_3066.py) | Java deserialization vulnerability in the Apache BlazeDS library in Adobe ColdFusion | Remote |
| [CVE-2017-7921](agent/exploits/cve_2017_7921.py) | Hikvision IP camera improper authentication (CVE-2017-7921) | Remote |
| [CVE-2017-12637](agent/exploits/cve_2017_12637.py) | SAP NetWeaver AS Java scheduler directory traversal (CVE-2017-12637) | Remote |
| [CVE-2017-1000170](agent/exploits/cve_2017_1000170.py) | jqueryFileTree 2.1.5 and older directory traversal (CVE-2017-1000170) | Remote |

</details>

<details><summary><b>2016 — 3 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2016-2386](agent/exploits/cve_2016_2386.py) | SAP NetWeaver SQL Injection Vulnerability | Remote |
| [CVE-2016-3081](agent/exploits/cve_2016_3081.py) | Apache Struts 2 S2-032 remote code execution via OGNL method prefix (CVE-2016-3081) | Remote |
| [CVE-2016-15043](agent/exploits/wordpress_readme_2026.py) | WP Mobile Detector (CVE-2016-15043) | Remote |

</details>

<details><summary><b>2015 — 2 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2015-4852](agent/exploits/cve_2015_4852.py) | Oracle WebLogic Server - T3 Deserialization Remote Code Execution (CVE-2015-4852) | Remote |
| [CVE-2015-5471](agent/exploits/cve_2015_5471.py) | WordPress Swim Team plugin <= 1.44.10777 arbitrary file read (CVE-2015-5471) | Remote |

</details>

<details><summary><b>2014 — 5 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2014-0780](agent/exploits/cve_2014_0780.py) | Indusoft Web Studio Directory Traversal. | Remote |
| [CVE-2014-2120](agent/exploits/cve_2014_2120.py) | Cisco ASA WebVPN Login Page XSS Vulnerability | Remote |
| [CVE-2014-2383](agent/exploits/cve_2014_2383.py) | dompdf before 0.6.1 local file inclusion via php:// wrapper (CVE-2014-2383) | Remote |
| [CVE-2014-5181](agent/exploits/cve_2014_5181.py) | Last.fm Rotation WordPress plugin local file inclusion (CVE-2014-5181) | Remote |
| [CVE-2014-7169](agent/exploits/cve_2014_7169.py) | GNU Bourne-Again Shell (Bash) Arbitrary Code Execution Vulnerability. | Remote |

</details>

<details><summary><b>2012 — 1 CVE</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2012-1823](agent/exploits/cve_2012_1823.py) | PHP-CGI query string argument injection | Remote |

</details>

<details><summary><b>2010 — 2 CVEs</b></summary>

| CVE | What is detected | Detector |
| --- | --- | --- |
| [CVE-2010-2507](agent/exploits/cve_2010_2507.py) | Joomla Picasa2Gallery component 1.2.8 and earlier directory traversal (CVE-2010-2507) | Remote |
| [CVE-2010-4344](agent/exploits/cve_2010_4344.py) | Exim < 4.70 - Remote Code Execution (string_format heap overflow) | Remote |

</details>

### Non-CVE exposure checks

| Check | Detector |
| --- | --- |
| Unauthenticated Android Debug Bridge (ADB) | [exposed_adb.py](agent/exploits/exposed_adb.py) |
| Exposed Docker Registry API | [exposed_docker_resgistry_api.py](agent/exploits/exposed_docker_resgistry_api.py) |
| Jetpack contact-form data exposure | [jetpack_version_detection.py](agent/exploits/jetpack_version_detection.py) |
| Cacti 4HTTP2SHELL guest-profile stored SQL injection | [cacti_guest_settings_exploit.py](agent/exploits/cacti_guest_settings_exploit.py) · [notes](docs/cacti-4http2shell.md) |
| Apereo CAS 7.3.x theme-header SpEL injection (potential exposure) | [cve_2026_41901_cas.py](agent/exploits/cve_2026_41901_cas.py) · [notes](docs/cve-2026-41901-cas.md) |
| MapServer OGC API Features feature-id SQL injection | [mapserver_ogcapi_sqli.py](agent/exploits/mapserver_ogcapi_sqli.py) · [notes](docs/mapserver-ogcapi-sqli.md) |
| Adminer through 6.3.3 PDO PostgreSQL database-name NUL truncation | [ghsa_ppcf_545x_q33p.py](agent/exploits/ghsa_ppcf_545x_q33p.py) · [notes](docs/ghsa-ppcf-545x-q33p.md) |

### Coverage notes

- A missing finding does not establish that a target is patched. Installed
  hotfixes, backports and effective mitigations may require authenticated
  verification.
- Remote checks use service metadata and bounded probes. Some findings
  explicitly leave exploitability unconfirmed. Checks that leave a webhook row
  — the CVE-2026-73689 baseline inserts one `spool_result` row, and a fixed
  host's injected request may insert one more — document that in the detector's
  doc page, e.g. [docs/cve-2026-73689.md](docs/cve-2026-73689.md).
- The CVE-2026-32855 probe uses the affected remote-upload action itself: it
  writes one uniquely named file under the application's file-manager root on a
  target that accepts the cookie-less upload (any pre-4.2.0 target with remote
  upload enabled, or a 4.2.0 deployment whose CSRF check does not bind the token
  to a session; upstream 4.2.0's session-bound CSRF check rejects the upload and
  writes nothing), reads back only the file it uploaded (the server's own i18n
  document on a vulnerable host; no read-back occurs on upstream 4.2.0, where
  the session-bound CSRF check rejects the upload), and requests the file's
  deletion in the same run when the shared deadline has not expired; if the
  delete is refused or the deadline expires before it can be requested, one
  small `ostorlab-ifm-ssrf-<random>.txt` file can remain. It contacts no other
  internal host and retains no application data; see
  [docs/cve-2026-32855.md](docs/cve-2026-32855.md).
- Credential-bypass checks that mint a token from a public in-product secret
  confirm it is accepted using non-sensitive identity, RBAC or version-metadata
  endpoints, except for the explicit read-only exceptions enumerated under
  "Checks that need more than a metadata read" (CVE-2026-155113 and
  CVE-2026-163630). Apart from the two enumerated read-only exceptions below,
  these checks do not read user records, API tokens or per-user data and do not
  change state. Except for the enumerated
  CVE-2026-155113 exception — the anonymous `/api/config` layout envelope and
  the three backup-scheduling keys (`lastBackupTime`, `nextBackupTime`,
  `backupExists`), checked for presence only — and the enumerated
  CVE-2026-163630 exception — `GET <base>/api/projects/` fetched only to verify
  the opening `{"projects": [` envelope, with the rest of the body discarded
  without parsing, retaining or reporting project, user or account records —
  the inspected bodies are limited to the forged token's own echoed claims,
  non-sensitive release metadata (such as `GetVersion`), the non-sensitive RBAC
  role listing (checked only for shape and never reported), and, for an
  elevated-role proof, a missing-resource response envelope that cannot contain
  application data. Default-credential checks read the affected account's own
  metadata and are documented in their modules.
- Java Shell library checks read the documented public Actuator application
  SBOM when available and also accept owner-supplied offline inventory. Findings
  report potential package exposure with runtime prerequisites unconfirmed. See
  [boundaries and evidence schema](docs/shell-java-libraries.md).
- Inventory assessments cover only the supplied evidence; they do not collect
  inventory, authenticate, or verify operator assertions.
- The list is derived from the detector registry and the inventory assessor
  modules. Add new detectors to both the code and this list.

## Contributing

We welcome contributions from the community. Whether you are submitting bug
reports, feature requests or code contributions, please
[open an issue](https://github.com/Ostorlab/agent_asteroid/issues/new) or
[submit a pull request](https://github.com/Ostorlab/agent_asteroid/pulls).

## Join the Community

Follow us on [Twitter](https://twitter.com/ostorlab) and join the
[Discord server](https://discord.gg/ostorlab).

## License

Apache 2.0. See [LICENSE](LICENSE).
