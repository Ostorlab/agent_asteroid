# Adminer PDO PostgreSQL database-name NUL truncation (GHSA-ppcf-545x-q33p)

**Adminer through 6.3.3 with the PDO PostgreSQL driver selected (`?ext=pdo` and `pdo_pgsql` loaded) truncates the login page's `db` value at a NUL byte inside `PdoDb::dsn()`, letting an unauthenticated visitor redirect libpq to an attacker-controlled PostgreSQL server and run code as the web-server user (CWE-88/CWE-158, CVSS 3.1 9.8). The fix in 6.3.4 refuses a NUL in `PdoDb::dsn()` for every PDO driver.**

PDO cuts the DSN at the NUL and loses the closing quote; `pdo_pgsql` appends `user='...'`, so libpq reads the user name as connection options. An `sslkey=...:engine` value in that user name makes libpq load a shared library, running code as the web-server user. The login page connects before any credential check.

## How does the detector verify the vulnerability?

The detector proves the vulnerable `PdoDb::dsn()` path with a control-plus-probe differential: it posts two synthetic PostgreSQL login submissions to the Adminer login page with the PostgreSQL server field set to the reserved non-resolving host `ostorlab-invalid.invalid:65432` — one with a normal `db` value and one with a NUL byte in `db` — and reports only when the control returns a libpq connection error and the NUL login returns a libpq connection-info parse error that differs from it (the fixed server answers `Invalid credentials.`).

Attribution requires the Adminer product marker, the `name="token"` input and an `auth[driver]` select carrying a `pgsql` option; the version is read from the `<span class='version'>` footer or the `verifyVersion` call when present, and the finding omits the release when both are absent. The discovery `scanned_path` is probed first, and `target.path` only when it differs and the first path produced no finding. The login POSTs use the resolved login URL after any same-origin redirect on the login-page read.

- **Base requests per attributed path (at most four):** login-page read, control POST, a second login-page read for a fresh CSRF token, NUL POST. Each POST appends `?ext=pdo` and sends `auth[driver]=pgsql`.
- **Redirect follows:** at most one same-origin follow per login-page read and per login POST — a GET for a read and for 301/302/303 on a POST, a repeated POST with the same form data for 307/308 on a POST.
- **Ceiling:** eight requests per candidate path, sixteen across both paths. No request is retried outside a followed redirect.

The probe caps each response body at 64 KiB within one shared 15-second deadline, sends no credential — the synthetic username and password are probe values — and replays only the target-issued anonymous Adminer session cookie between each login-page read and its matching POST so the CSRF token validates, discarding its copy of the cookie when the probe session closes. It uploads no library, runs no code, contacts no database successfully and changes no application data or configuration; the anonymous PHP session the login-page read allocates on the target remains until PHP's session garbage collection expires it.

## How was the detector validated?

Validated against the real Adminer 6.3.3 and 6.3.4 single-file releases served by PHP 8.4.23 with `pdo_pgsql` — the detector reports 6.3.3 and stays silent on 6.3.4 — plus a loopback protocol mock covering four negative cases. Conclusive on the curated cases: TP 1 / TN 5. TP means true positive (the detector raised the finding); TN means true negative (no finding).

| Case | Control response | NUL login response | Detector |
|---|---|---|---|
| Real Adminer 6.3.3 (PHP 8.4.23, `pdo_pgsql`) | `SQLSTATE[08006] [7] could not translate host name ...` | `SQLSTATE[08006] [7] missing "=" after "u'" in connection info string` | TP |
| Real Adminer 6.3.4 (PHP 8.4.23, `pdo_pgsql`) | `SQLSTATE[08006] [7] could not translate host name ...` | `Invalid credentials.` | TN (real) |
| Mock: Adminer page without login markers | — | — | TN (mock) |
| Mock: control without the PDO error | `Invalid credentials.` | — | TN (mock) |
| Mock: NUL stripped by the server | `SQLSTATE[08006] [7] could not translate host name ...` | `SQLSTATE[08006] [7] could not translate host name ...` | TN (mock) |
| Mock: NUL login returns another connection error | `SQLSTATE[08006] [7] could not translate host name ...` | `SQLSTATE[08006] [7] could not receive data from server: Connection reset by peer` | TN (mock) |

Focused tests (26 passed, including the loopback protocol mock):

```sh
python -m pytest tests/exploits/ghsa_ppcf_545x_q33p_test.py
```

The focused run plus the registry and definitions suites is 40 passed, and `tests/asteroid_agent_test.py` is 188 passed. Independent held-out evaluation is pending.

## Does the fingerprint inventory identify Adminer?

The companion `Ostorlab/agent_whatweb` Adminer plugin identifies the product but does not extract a release on the merged branch, so fingerprint-based inventory carries no version for Adminer. [agent_whatweb #335](https://github.com/Ostorlab/agent_whatweb/pull/335) moves the version regexes into `matches` and adds a behavioral check; validated with WhatWeb 0.6.4 against the real 6.3.3 and 6.3.4 pages. The detector reads the version from the login page itself, so the finding does not depend on the fingerprint.

## What does the detector miss?

The detector misses deployments without `pdo_pgsql`, hosts that strip the NUL byte or block `?ext=pdo`, login pages rendered without the `token` input or the `pgsql` driver option, and it confirms the DSN truncation rather than code execution.

- A deployment without `pdo_pgsql` does not reach the vulnerable `PdoDb::dsn()` path and is not reported; because the probe appends `?ext=pdo`, a host with both extensions that normally selects the native driver still reaches `PdoDb::dsn()` and is reported.
- A reverse proxy, WAF or PHP configuration that strips the NUL byte from the posted `db` field produces the control error and is not reported; a proxy or WAF that blocks or rewrites `?ext=pdo` hides the probe.
- A login page rendered without the `token` input or the `pgsql` driver option is not attributed.
- Network errors, timeouts past the shared 15-second deadline, and a response whose `<div class='error'>` block falls past the 64 KiB body cap are inconclusive and emit nothing.
- The check confirms the DSN truncation, not the code-execution step; a finding means the vulnerable condition is reachable, not that code was run.

## How do I remediate?

Upgrade Adminer to [6.3.4](https://github.com/vrana/adminer/releases/tag/v6.3.4), which rejects a NUL byte in `PdoDb::dsn()`. If an upgrade is not immediate:

- Put HTTP authentication in front of Adminer.
- Force Adminer onto the native driver: reject any request carrying an `ext` query override (including `ext=pdo`) at the reverse proxy, or unload `pdo_pgsql` — and remove `adminer/include/pdo.inc.php` — where no Adminer driver depends on it.
- Reject login requests whose query string or POST body carries a decoded NUL byte (`%00` or raw `0x00`).
- Keep the login page off untrusted networks.
- Inspect WAF or reverse-proxy request-body logs for a login POST carrying a NUL byte in `auth[db]` and an `sslkey` value in `auth[username]`.

Treat any logged request matching those markers as possible code execution under the web-server account.

## Run the check

```sh
oxo scan run --install --agent agent/ostorlab/asteroid link \
  --url https://adminer.example.com/adminer.php --method GET
```

The registered detector is [`agent/exploits/ghsa_ppcf_545x_q33p.py`](../agent/exploits/ghsa_ppcf_545x_q33p.py). This check has no CVE id, so it runs in any scan of an http/https target and cannot be selected through `custom_cve_list`.

## References

- [GHSA-ppcf-545x-q33p](https://github.com/vrana/adminer/security/advisories/GHSA-ppcf-545x-q33p)
- [Adminer 6.3.4 release](https://github.com/vrana/adminer/releases/tag/v6.3.4)
- [Vulnerable `PdoDb::dsn()` source](https://github.com/vrana/adminer/blob/v6.3.3/adminer/include/pdo.inc.php)
