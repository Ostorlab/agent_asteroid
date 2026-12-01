# Cacti 4HTTP2SHELL guest-profile stored SQL injection (no CVE)

**4HTTP2SHELL** (originally **4HTTP2ROOT**) is an unauthenticated stored SQL
injection in Cacti through 1.2.31 that becomes remote command execution when
the guest account is enabled. The Cacti advisory is
[GHSA-5x85-g4vc-gq53](https://github.com/Cacti/cacti/security/advisories/GHSA-5x85-g4vc-gq53)
(CWE-89/CWE-20, CVSS 3.1 8.8 `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`); no CVE
identifier is assigned at the time of writing.

`auth_profile.php?action=update_data` stores the posted `value` for a known user
setting without validating its type. `preview_graphs_per_page` is later used as
the default of the `graphs` request variable on the graph preview page.

`validate_store_request_vars()` applies that default without the configured
integer filter, and `get_allowed_graphs()` concatenates it into a `LIMIT`
clause sent through a PDO connection that keeps emulated prepares and
multi-statements enabled. A normal user can therefore append arbitrary
statements; the advisory describes read/write access to the Cacti database and
administrator takeover.

With the guest account enabled (disabled by default), the public chain reaches
the same primitive without authentication. It stores an `UPDATE poller_item`
statement in the guest setting, requests the graph preview to execute it, and
then asks the guest-reachable realtime poller to run the stored command. The
1.2.31 maintenance commit
[`8910e2a`](https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb)
(shipping in 1.2.32) rejects guest profile writes and validates graph
pagination.

Sources checked 1 December 2026: the Cacti advisory, the
[fix commit](https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb)
and [patch](https://github.com/Cacti/cacti/commit/8910e2aa42bf30d313bdce91c562cb377f3442eb.patch),
the [public 4HTTP2SHELL write-up](https://github.com/ekomsSavior/Sad-Girls-0day-Club/tree/main/4http2shell),
the [watchTowr exploitation FAQ](https://watchtowr.com/intelligence/4http2root-cacti-zero-day-faq/),
and the [Previdian note](https://blog.previdian.com/cacti-zero-day-what-we-know-so-far/).

## How does the detector verify the vulnerability?

1. Read `GET /index.php` and require the exact `Login to Cacti` title plus a
   product-specific login body marker (`cactiLoginLogo`, `cactiLoginTable` or
   `auth_profile.php`). A title-only page is not product evidence.
2. Read `GET /auth_profile.php?tab=general&header=false`. A guest-enabled Cacti
   returns the guest profile with a `csrfMagicToken` and the hidden guest
   username. A site with guest access disabled redirects to the login page and
   is not probed further.
3. Store `preview_graphs_per_page=10` through
   `POST /auth_profile.php?tab=general&action=update_data`, then request
   `GET /graph_view.php?action=preview&page=1&reset=1` and measure the elapsed
   time. This is the numeric control. If it takes more than 1.2 s, the probe
   stops and reports nothing without storing the injection. A fixed server
   rejects the profile write with HTTP 403, so the probe stops before
   requesting the preview.
4. Store `preview_graphs_per_page=10;DO SLEEP(2)`, repeat the preview, and
   require at least 1.8 s.
5. Store `10` again, repeat the preview, and require both controls to finish in
   at most 1.2 s and the injected preview to exceed the slower control by at
   least 1.5 s, with the same HTTP 200 response. The setting is restored to its
   parsed numeric value, or `20`, in a `finally` block.

The only SQL statement introduced by the timing payload is `DO SLEEP(2)`.
The probe also writes the plain numeric control `10` and restores the parsed
original numeric value, or `20`, in a `finally` block. It never stores an
`UPDATE`, poller value, command or data-extraction payload, never requests
`graph_realtime.php`, never extracts a database row or unrelated configuration value, and changes no
other state. The finding confirms the SQL injection, not the command execution
in the public chain.

## How was the detector validated?

Official Cacti release tarballs installed on PHP 8.4.28 and MariaDB 11.8.9,
served on loopback with the PHP built-in server. TP means true positive
(the detector raised the finding); TN means true negative (no finding).

| Fixture | Port | Result |
| --- | ---: | --- |
| Cacti 1.2.31, guest enabled | 18096 | TP |
| Cacti 1.2.30, guest enabled | 18098 | TP (variant) |
| Cacti 1.2.31 + `8910e2a` fix | 18097 | TN (fixed backport, banner still 1.2.31) |
| Cacti 1.2.31, guest disabled | 18096 | TN (default configuration) |
| Cacti-shaped lookalike, no guest profile | 18099 | TN |

The fixed backport was applied to the 1.2.31 tree with `git apply` of the
vendor patch. The guest-disabled case was the same 1.2.31 instance with
`guest_user=0`.

## What does a positive finding claim?

The finding confirms that an unauthenticated guest session stored a stacked
`DO SLEEP(2)` statement in `preview_graphs_per_page` and that the graph preview
executed it, measured against two numeric controls. It does not claim that
`poller_item` was modified, that a command ran, or that administrator access
was obtained.

## What does the detector miss?

- Guest access disabled (the default): the unauthenticated guest path does not
  exist, so this check does not report it. The same stored SQL injection is
  reachable by a normal authenticated user, but Asteroid has no credential
  input to exercise that path.
- A WAF or reverse proxy that blocks `auth_profile.php` or
  `graph_view.php?action=preview`, a control request slower than 1.2 s, a
  preview response that is not HTML, and network errors, timeouts, redirects or
  oversized bodies are inconclusive and produce no finding.
- A custom theme or localized login page that removes every accepted product
  marker is not attributed. That is a false negative, not a false positive.
- The check changes the guest user's `preview_graphs_per_page` setting for the
  duration of the probe and restores it. A crash between the write and the
  restore can leave the probe value behind; the value is a numeric setting, not
  a poller command or credential.

## How do I remediate?

Apply the 1.2.31 maintenance patch `8910e2a`, and upgrade to Cacti 1.2.32 when
it ships. Until then, set the Guest User to `No User` under Console >
Configuration > Settings > Authentication, remove Update Profile (realm 20)
from untrusted accounts, and restrict the Cacti web interface to trusted
management networks. Review `settings_user` for non-numeric values in
`preview_graphs_per_page` and the other numeric display settings. Inspect
`poller_item` for unexpected command values; the public chain uses this
injection to run a command.

## Run the check

```sh
oxo scan run --install --agent agent/ostorlab/asteroid link \
  --url https://<cacti-host>/index.php --method GET
```

The registered detector is
[`agent/exploits/cacti_guest_settings_exploit.py`](../agent/exploits/cacti_guest_settings_exploit.py).

## Companion fingerprint

`Ostorlab/agent_whatweb` `plugins/cacti.rb` matches the exact `Login to Cacti`
title plus the `cactiLoginLogo` marker and extracts the release from the
`Version X.Y.Z |` footer. WhatWeb identified the real vulnerable 1.2.31,
1.2.30 and fixed-backport landings and rejected title-only and unrelated
lookalikes.
