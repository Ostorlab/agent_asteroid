# Adminer PDO PostgreSQL database-name NUL truncation (GHSA-ppcf-545x-q33p)

**Adminer through 6.3.3 with the PDO PostgreSQL driver selected (`?ext=pdo` and `pdo_pgsql` loaded) truncates the login page's `db` value at a NUL byte inside `PdoDb::dsn()`, letting an unauthenticated visitor redirect libpq to an attacker-controlled PostgreSQL server and run code as the web-server user (CWE-88/CWE-158, CVSS 3.1 9.8). The fix in 6.3.4 refuses a NUL in `PdoDb::dsn()` for every PDO driver.**

PDO cuts the DSN at the NUL and loses the closing quote; `pdo_pgsql` appends `user='...'`, so libpq reads the user name as connection options. An `sslkey=...:engine` value in that user name makes libpq load a shared library, running code as the web-server user. The login page connects before any credential check, and the official Docker image is affected as published.

## How does the detector verify the vulnerability?

`agent/exploits/ghsa_ppcf-545x-q33p.py` attributes the Adminer login page from the `name="token"` input and an `auth[driver]` select carrying a `pgsql` option, and reads the version from the `<span class='version'>` footer or the `verifyVersion` call when present (a page that omits both is still probed, and the finding then omits the release). It reads the login page, posts a synthetic login to the reserved non-resolving host `ostorlab-invalid.invalid:65432` with a normal `db` value (the control), re-reads the login page for a fresh CSRF token, and posts the same login with a NUL byte in `db`; each login POST appends `?ext=pdo` and sends `auth[driver]=pgsql`. Four base requests per candidate path (`target.path` and, when distinct, the URL asset's `scanned_path`), plus at most one same-origin redirect follow per login (up to six requests per path), with no retries. The control must return a libpq connection error, proving the PDO PostgreSQL path is reachable. The NUL login must then return a libpq connection-info parse error that differs from the control; the fixed server returns the ordinary `Invalid credentials.` rejection. URL assets whose `scanned_path` differs from `target.path` are probed at both paths.

It caps each response body at 64 KiB within one shared 15-second deadline, sends no credential, uploads no library, runs no code and changes no state. The synthetic username and password are probe values.

## How was the detector validated?

TP means true positive (the detector raised the finding); TN means true negative (no finding). Conclusive on the curated cases: TP 1 / TN 4.

| Case | Control | NUL login | Detector |
|---|---|---|---|
| Real Adminer 6.3.3 (PHP 8.4.23, `pdo_pgsql`) | `SQLSTATE[08006] [7] could not translate host name ...` | `SQLSTATE[08006] [7] missing "=" after "u'" in connection info string` | TP |
| Real Adminer 6.3.4 (PHP 8.4.23, `pdo_pgsql`) | same connection error | `Invalid credentials.` | TN (real) |
| Mock: Adminer page without login markers | — | — | TN (mock) |
| Mock: control without the PDO error | `Invalid credentials.` | — | TN (mock) |
| Mock: NUL stripped by the server | connection error | same as control | TN (mock) |

Focused tests (13 passed, including the loopback protocol mock):

```sh
python -m pytest tests/exploits/ghsa_ppcf_545x_q33p_test.py
```

The focused plus registry/definitions run is 27 passed, and `tests/asteroid_agent_test.py` is 188 passed. `ruff check`, `ruff format --check` and changed-file mypy are clean. Independent held-out evaluation is pending.

The companion `Ostorlab/agent_whatweb` Adminer plugin identifies the product but does not extract a release on the merged branch, so fingerprint-based inventory carries no version for Adminer. [agent_whatweb #335](https://github.com/Ostorlab/agent_whatweb/pull/335) moves the version regexes into `matches` and adds a behavioural check; validated with WhatWeb 0.6.4 against the real 6.3.3 and 6.3.4 pages. The detector reads the version from the login page itself, so the finding does not depend on the fingerprint.

## What does the detector miss?

- A deployment without `pdo_pgsql` does not reach the vulnerable `PdoDb::dsn()` path and is not reported; because the probe appends `?ext=pdo`, a host with both extensions that normally selects the native driver still reaches `PdoDb::dsn()` and is reported.
- A reverse proxy, WAF or PHP configuration that strips the NUL byte from the posted `db` field produces the control error and is not reported; a proxy or WAF that blocks or rewrites `?ext=pdo` hides the probe.
- A login page rendered without the `token` input or the `pgsql` driver option is not attributed.
- Network errors, timeouts past the shared 15-second deadline, an oversized body and a response with no `<div class='error'>` block are inconclusive and emit nothing.
- The check confirms the DSN truncation, not the code-execution step; a finding means the vulnerable condition is reachable, not that code was run.

## How do I remediate?

Upgrade Adminer to [6.3.4](https://github.com/vrana/adminer/releases/tag/v6.3.4), which rejects a NUL byte in `PdoDb::dsn()`. If an upgrade is not immediate, put HTTP authentication in front of Adminer, reject login requests whose query string or POST body carries a decoded NUL byte (`%00` or raw `0x00`), keep the login page off untrusted networks, and inspect WAF or reverse-proxy request-body logs for a login POST with a NUL byte in `auth[db]` and an `sslkey` value in `auth[username]` — treat any such request as possible code execution under the web-server account.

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
