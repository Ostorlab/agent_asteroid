# CloudCmd web editor static path traversal (CVE-2026-163931, CVE-2026-163932, CVE-2026-163933, CVE-2026-163934)

Four sibling web-editor packages maintained under the CloudCmd organisation
share the same static-file handler: **edward** (CVE-2026-163931), **dword**
(CVE-2026-163932), **deepword** (CVE-2026-163933) and **qword**
(CVE-2026-163934). In affected releases each package mounts a router at a
package-specific prefix (default `/edward`, `/dword`, `/deepword` or `/qword`)
whose `staticFn()` resolves the caller-controlled path with
`path.normalize(DIR_ROOT + req.url)` and passes the result to
`res.sendFile()` without checking that it stays inside the package directory.
A raw request carrying `..` segments under the editor prefix therefore reads
any file the server process can read, without authentication.

| Package | CVE | Affected | Fixed | Fix commit | Score |
| --- | --- | --- | --- | --- | --- |
| edward | CVE-2026-163931 | before 16.0.7 | 16.0.7 | `4e08dd92` | CVSS 3.1 7.5 / 4.0 8.7 |
| dword | CVE-2026-163932 | before 16.0.7 | 16.0.7 | `63efbc28` | CVSS 3.1 7.5 / 4.0 8.7 |
| deepword | CVE-2026-163933 | before 11.0.4 | 11.0.4 | `6bf6dacd` | CVSS 3.1 7.5 / 4.0 8.7 |
| qword | CVE-2026-163934 | before 1.1.26 | 1.1.26 | `ee2ddfeb` | CVSS 3.1 7.5 / 4.0 8.7 |

All four advisories were published on 1 January 2027 and rate the issues
HIGH (CWE-22, path traversal; CVSS 3.1 7.5 and CVSS 4.0 8.7). qword's shipped
landing still carries the title `Dword` although its editor script is
`/qword/qword.js`; that mismatch is recorded and matched explicitly.

## What causes the traversal, and what fixed it?

Each package's `server/index.js` registers `router.route()` for the
`${prefix}/*path` pattern with a middleware that strips the editor prefix
from `req.url` and after its other handlers calls `staticFn()`:

```js
function staticFn(req, res) {
    const file = path.normalize(DIR_ROOT + req.url);
    res.sendFile(file);
}
```

`DIR_ROOT` is the package directory (`__dirname/..`). `path.normalize()`
collapses the `..` segments but does not keep the result under `DIR_ROOT`:
`GET /edward/../../../../etc/hostname` climbs out of the install path, and once
the up-segments reach `/` the result is `/etc/hostname` — extra `..` segments
are harmless there, which is why the detector sends twelve. `res.sendFile()`
serves it, with no credential, cookie or request body involved.

The fixed releases normalize `DIR_ROOT` and refuse any resolved path that is
not the root itself or a child of it:

```js
const sep = DIR_ROOT.endsWith(path.sep) ? '' : path.sep;
if (file !== DIR_ROOT && !file.startsWith(DIR_ROOT + sep))
    return res.sendStatus(404);
```

The fix commits are listed in the table above; the vulnerable locations are
`server/index.js` at the published tags (edward v16.0.6 lines 193–196, dword
v16.0.6 lines 180–183, deepword v11.0.3 lines 187–190, qword v1.1.25 lines
180–183).

## How does the detector verify the traversal?

1. It walks at most three deployment-prefix bases from the scanned URL,
   deepest first and always ending at the origin root, reading `GET <base>/`
   (128 KiB cap, read to completion so a landing carrying a second package's
   markers is rejected rather than truncated).
2. It attributes one package from the shipped standalone landing, which must
   answer HTTP 200 `text/html` and contain both the exact `<title>` and the
   literal script tag (`<title>Edward</title>` plus
   `<script src="/edward/edward.js"></script>`, `<title>Dword</title>` plus
   `<script src="/dword/dword.js"></script>`, `<title>Deepword</title>` plus
   `<script src="/deepword/deepword.js"></script>`, or `<title>Dword</title>`
   plus `<script src="/qword/qword.js"></script>`). A landing matching zero or
   more than one package is not attributed.
3. Under the attributed base it requests a random missing file through the
   same raw traversal shape,
   `GET <base>/edward/<12×../>etc/ostorlab-<16 hex>.missing` (with `/edward`
   swapped for the attributed package's route prefix), keeping the literal
   `..` segments on the wire; it requires HTTP 404 or 410 so a catch-all that
   serves a file for every traversal path is rejected.
4. It then requests
   `GET <base>/edward/<12×../>etc/hostname` (same prefix substitution) and
   reports only for HTTP 200 with a hostname-shaped body — at most 253
   characters, alphanumeric at both ends, ASCII letters, digits, dots and
   hyphens only, plus an optional trailing LF, CR or CRLF. The body is
   discarded.

The check sends anonymous `GET` requests only, at most nine under one
20-second deadline, with 8 KiB file caps. It sends no credential, cookie or
request body, follows no redirect and changes no state. It confirms the
unauthenticated file read, not disclosure of any specific secret. The
containment check is behavioural and never version-gated, so a fixed build or
backport that keeps an old landing is a clean negative, while an old build
with the containment guard applied is also a clean negative.

## What does a positive finding claim?

A positive finding confirms that the attributed CloudCmd editor package
resolved a raw request carrying `..` segments outside its package directory
and served a hostname-shaped body (at most 253 characters, optional trailing
newline) from `/etc/hostname` without authentication — the traversal and
response shape fixed by the containment guard in the releases above. It does not
claim that `/etc/passwd`, a credential or any other file was read, and it does
not claim code execution.

## What does the detector miss or misreport?

The detector misses deployments whose landing is not the package's standalone
editor page, hosts without a readable `/etc/hostname`, deployments behind a
reverse proxy that normalises dot segments, and deployments that override the
package prefix; timeouts, redirects, transport errors and responses outside
the evidence contract emit no finding.

- **Attribution requires the package landing:** the marker pair is the shipped
  standalone `index.html`. A host application that serves its own landing at
  `/` while mounting one of the routers under its prefix is not attributed.
- **Fixed `/etc/hostname` oracle:** a non-Linux host, or a container without
  `/etc/hostname`, is not confirmed. The check never requests `/etc/passwd`
  or any product file.
- **Dot-segment-normalising proxy:** a proxy that collapses `..` before the
  router sees it turns both the control and the traversal into ordinary
  404s; the deployment is a clean negative (false negative).
- **Prefix must match the route default:** the check uses each package's
  default prefix (`/edward`, `/dword`, `/deepword`, `/qword`). A deployment
  that passes a different `prefix` option is not detected.
- **Hostname-shaped 200 body from a non-`/etc/hostname` handler (misreport
  path):** a handler that answers the traversal path with an HTTP 200 body
  matching the hostname shape (which rejects a hostname containing an
  underscore) without serving `/etc/hostname` is reported; the missing-file
  control and the landing markers bound this, but the body is never compared
  with the target's real hostname.
- **No version gate:** a fixed build, or a backport carrying the containment
  guard with an old landing, is a clean negative; an older package with the
  guard patched in is also negative.
- **Inconclusive (no finding emitted):** timeout, connection reset, redirect,
  ambiguous or absent landing markers, a missing-file control that is not
  404/410, or a traversal response that is not hostname-shaped.

## How was the detector validated?

Eight real npm releases ran on loopback (Node.js 22.24.0, each package's
bundled standalone `bin` server with a synthetic `doc.md`), with an
independent raw-socket oracle and the registered
`CloudCmdEditorStaticTraversalExploit` in separate processes. Dependencies
were installed from the published packages; `try-catch@4.1.1` was installed
alongside because `@cloudcmd/dropbox@6.2.0`, pulled in transitively by all
four packages, imports it as a runtime dependency although it is declared only
in that package's devDependencies.

| Case | Expected | Oracle | Detector |
| --- | --- | --- | --- |
| Real edward 16.0.6 | vulnerable | landing markers, control 404, traversal returns `/etc/hostname` | **TP** |
| Real dword 16.0.6 | vulnerable | same | **TP** |
| Real deepword 11.0.3 | vulnerable | same | **TP** |
| Real qword 1.1.25 | vulnerable | same | **TP** |
| Real edward 16.0.7 | fixed | landing markers, control 404, traversal 404 | **TN** |
| Real dword 16.0.7 | fixed | same | **TN** |
| Real deepword 11.0.4 | fixed | same | **TN** |
| Real qword 1.1.26 | fixed | same | **TN** |
| Vulnerable edward 16.0.6 behind a `/app/` prefix-preserving proxy | vulnerable | landing markers under `/app/`, control 404, traversal returns `/etc/hostname` | **TP** |
| Fixed edward 16.0.7 behind the same `/app/` proxy | fixed | traversal 404 | **TN** |
| Title-only lookalike landing | benign | no script marker | **TN** |
| Script-only lookalike landing | benign | no title marker | **TN** |
| Two-product ambiguous landing | benign | two marker pairs | **TN** |
| Catch-all serving the hostname file for every traversal path | benign | control also 200 | **TN** |
| Non-hostname traversal body | benign | body is HTML | **TN** |
| Fixed-shape mock | benign | traversal and control 404 | **TN** |
| Dot-segment-normalising mock | benign | traversal resolves to `/etc/hostname` and falls through 404 | **TN** |
| Plain unrelated 404 service | benign | no landing | **TN** |

**TP 5 / TN 13 / FP 0 / FN 0 / inconclusive 0 across 18 executed cases — 10
runs of real npm releases (eight direct and two behind the `/app/` proxy) and
eight synthetic lookalike services.**

Real-internet deployment and independent held-out evaluation remain pending;
curated fixtures are not a production false-positive rate.

The focused suite `tests/exploits/cloudcmd_editors_test.py` has 32 passing
tests; focused + `tests/exploits_registry_test.py` + `tests/definitions_test.py`
is 48 passing; the `custom_cve_list` selection test loads the same detector for
each of the four CVEs.

## How do you scan for these CVEs?

Pass any of `CVE-2026-163931`, `CVE-2026-163932`, `CVE-2026-163933` or
`CVE-2026-163934` in `custom_cve_list` and point `--url` at the editor origin
or mount prefix to run this check alone; the detector walks up to three
deployment prefixes from the target URL and attributes whichever of the four
packages serves its landing.

```sh
oxo scan run --install --agent agent/ostorlab/asteroid \
  --arg 'custom_cve_list:["CVE-2026-163931"]' link \
  --url http://editor.example:1337/ --method GET
```

Or reproduce the traversal by hand on a non-production instance (the request
returns only the host file and changes nothing):

```sh
printf 'GET /edward/../../../../../../../../../../../../etc/hostname HTTP/1.1\r\nHost: editor.example:1337\r\nConnection: close\r\n\r\n' | nc editor.example 1337
```

A vulnerable package answers HTTP 200 with the host's hostname; a fixed
release answers HTTP 404. Swap `/edward` for `/dword`, `/deepword` or `/qword`
for the other three packages; the twelve `..` segments are the same depth the
detector sends.

## What is the companion fingerprint?

The web product family is owned by `Ostorlab/agent_whatweb`. The companion
fingerprint ships in [Ostorlab/agent_whatweb#367](https://github.com/Ostorlab/agent_whatweb/pull/367)
(agent_whatweb 2.0.136), which adds `plugins/edward.rb`, `plugins/dword.rb`,
`plugins/deepword.rb` and `plugins/qword.rb`. Each plugin matches the package's shipped standalone
landing (`<title>` plus its editor script path) and reads no release; version
extraction is a recorded gap because the landing carries no release. WhatWeb
0.6.4 identified the real vulnerable and fixed landings of all four packages
and rejected title-only, script-only, unrelated and backend-only lookalikes.

## How do I fix these vulnerabilities?

1. Update `edward` and `dword` to **16.0.7**, `deepword` to **11.0.4** and
   `qword` to **1.1.26** or later, or apply each package's containment-guard
   commit listed above.
2. If updating is not possible immediately, do not expose the standalone
   editor server, or any host application that mounts the editor router under
   its prefix, to untrusted networks; reject request targets carrying `..`
   segments under the editor prefix at the reverse proxy or WAF.
3. Review the editor server's access logs for traversal requests under the
   editor prefix and assess disclosure of files the server process could read
   (for example configuration or source files).

## References

- [edward advisory CVE-2026-163931](https://www.vulncheck.com/advisories/CVE-2026-163931)
- [dword advisory CVE-2026-163932](https://www.vulncheck.com/advisories/CVE-2026-163932)
- [deepword advisory CVE-2026-163933](https://www.vulncheck.com/advisories/CVE-2026-163933)
- [qword advisory CVE-2026-163934](https://www.vulncheck.com/advisories/CVE-2026-163934)
- [edward fix commit `4e08dd92`](https://github.com/cloudcmd/edward/commit/4e08dd9207bbd15f27b4445099acea7104cd85f3)
- [dword fix commit `63efbc28`](https://github.com/cloudcmd/dword/commit/63efbc2856761c2cba99497d17cb4007368404c4)
- [deepword fix commit `6bf6dacd`](https://github.com/cloudcmd/deepword/commit/6bf6dacdef1bb16b5e3b973773dd312187cb6aaf)
- [qword fix commit `ee2ddfeb`](https://github.com/cloudcmd/qword/commit/ee2ddfeb639bddefa40bad3472e9fbcc64c18412)
- [edward repository](https://github.com/cloudcmd/edward)
- [dword repository](https://github.com/cloudcmd/dword)
- [deepword repository](https://github.com/cloudcmd/deepword)
- [qword repository](https://github.com/cloudcmd/qword)
- [CVE-2026-163931 record](https://www.cve.org/CVERecord?id=CVE-2026-163931)
- [CVE-2026-163932 record](https://www.cve.org/CVERecord?id=CVE-2026-163932)
- [CVE-2026-163933 record](https://www.cve.org/CVERecord?id=CVE-2026-163933)
- [CVE-2026-163934 record](https://www.cve.org/CVERecord?id=CVE-2026-163934)
