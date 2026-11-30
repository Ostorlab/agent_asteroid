# GHSA-cfvg-5q96-8mhm: RabbitMQ management OAuth2 token-endpoint proxy allows unauthenticated token requests

**[GHSA-cfvg-5q96-8mhm](https://github.com/rabbitmq/rabbitmq-server/security/advisories/GHSA-cfvg-5q96-8mhm)
is a missing-authentication flaw in the RabbitMQ management plugin's OAuth2
token-endpoint proxy** (CWE-306; GitHub Critical; CVSS 4.0 9.1
`AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N`). The advisory has no CVE id.

The management plugin registers
`/js/oidc-oauth/token-endpoint/<resource-server-id>` without an authentication
context
([dispatcher](https://github.com/rabbitmq/rabbitmq-server/blob/v4.4.0/deps/rabbitmq_management/src/rabbit_mgmt_dispatcher.erl)).

When the [documented OAuth2 management integration](https://www.rabbitmq.com/docs/oauth2)
is configured with `management.oauth_client_secret`, the proxy
([v4.4.0 source](https://github.com/rabbitmq/rabbitmq-server/blob/v4.4.0/deps/rabbitmq_management/src/rabbit_mgmt_oauth_token_proxy.erl))
relays every caller-supplied `grant_type` to the identity provider's token
endpoint and appends the configured client secret whenever the caller omits
`client_secret`.

An anonymous network peer can therefore make the broker act as its confidential
OAuth2 client. With a permissive provider, the returned token is accepted by
the management API and by the AMQP 0-9-1 listener in the SASL PLAIN password
position.

The fix
([PR #17937](https://github.com/rabbitmq/rabbitmq-server/pull/17937)) only
relays `authorization_code` and `refresh_token`. Every other grant is answered
locally with `{"error":"unsupported_grant_type"}` before any provider request
([v4.4.1 source](https://github.com/rabbitmq/rabbitmq-server/blob/v4.4.1/deps/rabbitmq_management/src/rabbit_mgmt_oauth_token_proxy.erl)).

**Affected:** RabbitMQ 4.4.0, 4.3.3 through 4.3.7 and 4.2.9 through 4.2.12 when
the management OAuth2 integration is enabled with a client secret (the
documented confidential-client setup).

**Fixed:** RabbitMQ 4.4.1, 4.3.8 and 4.2.13.

## How does the detector verify the relay?

**The detector confirms that the unauthenticated token-endpoint proxy relays a
grant that the fixed releases reject locally.**

The release version is only exposed by the authenticated `/api/overview`
endpoint, and the advisory has no CVE id, so the check uses the bootstrap proxy
flag and the relay differential instead of a version match.

1. An anonymous GET for the target base must return the RabbitMQ Management
   landing page: the exact `<title>RabbitMQ Management</title>` plus the
   `js/management-ejs.js` or `js/oidc-oauth/bootstrap.js` asset.
2. The unauthenticated `/js/oidc-oauth/bootstrap.js` document must parse as
   `set_oauth_settings(...)`, report `oauth_enabled: true`, and advertise at
   least one resource server with `use_token_endpoint_proxy: true`. That flag
   is set only when the deployment configured a client secret.
3. Up to two anonymous POSTs target
   `/js/oidc-oauth/token-endpoint/<resource-server-id>`: first
   `grant_type=client_credentials` with random `client_id`, `client_secret` and
   `scope`, then `grant_type=password` with random username and password values.
   A confirmed relay stops the probe; an unsupported first grant does not. A
   resource server that answers both grants with the local
   `unsupported_grant_type` error does not stop the check from probing the
   remaining proxy-enabled resource servers, up to three in sorted id order;
   a broker advertising more is only partially covered.
4. A provider OAuth error (`invalid_client`, `invalid_grant`, `invalid_scope`,
   `unauthorized_client`, ...) or a token document proves that the anonymous
   endpoint relayed the request. A non-400 `unsupported_grant_type` answer is
   also forwarded evidence; only HTTP 400 with that error matches the local
   fixed response. Fixed releases answer both grants locally with HTTP 400 and
   `{"error":"unsupported_grant_type"}`. A provider can return the same response,
   so two such answers are inconclusive and do not prove the server is fixed.

Only those requests are sent. A random `client_secret` is always supplied, so
the broker's configured secret is never used and no token is requested with the
broker's identity. The detector never retains or uses a returned token, sends
no cookie or Authorization header, follows no redirect and changes no state.

## What does a positive finding claim?

**The finding confirms that the unauthenticated management endpoint relayed a
token request to the configured identity provider.** It does not claim that a
specific token was minted, that a particular scope was granted, or that the
management API or AMQP listener accepted a token. The pre-fix secret-injection
path and its impact are established by the advisory and the v4.4.0 source; the
probe deliberately avoids exercising it with the broker's secret.

## What does the detector miss?

**Not reported by design (true negatives):**

- RabbitMQ 4.4.1, 4.3.8 and 4.2.13 and later, which answer the unsupported
  grants locally.
- A management UI without the OAuth2 integration, without a client secret, or
  without a resource server advertised through the proxy.
- A reverse proxy that answers the token path with a generic 401/403 HTML page,
  a 404 or a 405, or that redirects it.
- A non-RabbitMQ page that merely uses the same title or asset names without the
  bootstrap document.

**Coverage gaps (inconclusive):**

- A deployment whose provider rejects both `client_credentials` and `password`
  with `unsupported_grant_type`: the answer is indistinguishable from the fixed
  local error, so the result is inconclusive rather than a finding.

- A provider that is unreachable from the broker returns 502 in the pre-fix
  proxy; the check treats a bare 502 as inconclusive to avoid mistaking a
  reverse-proxy 502 for the vulnerability.
- A custom management path prefix is handled for the scanned base and the root,
  but a deployment that rewrites the bootstrap or token paths is not confirmed.
- The check probes at most three proxy-enabled resource servers, in sorted id
  order; a broker advertising more is only partially covered.
- Network errors, timeouts, oversized bodies and malformed responses are
  inconclusive and produce no finding; a missing finding is not proof that the
  server is fixed.
- The 4.2.9 through 4.2.12 range is supported by the advisory and the v4.2.x source but
  was not run as a fixture in this environment (the official 4.2 tags were not
  available; the v4.2.x branch carries the pre-fix relay).

**Evaluation status:** the fixture matrix is curated for this detector;
independent held-out evaluation is pending, so the results are development
validation, not a production false-positive rate or deployed coverage.

## How do I run the check?

The advisory has no CVE id, so the detector runs in a full scan rather than
through `custom_cve_list`:

```sh
oxo scan run --install --agent agent/ostorlab/asteroid url http://rabbitmq.example:15672/
```

The equivalent manual differential on the same origin is shown below. Replace
`<resource-server-id>` with an id advertised in the bootstrap document:

```sh
curl -s http://rabbitmq.example:15672/ | grep -i 'RabbitMQ Management'
curl -s http://rabbitmq.example:15672/js/oidc-oauth/bootstrap.js
curl -s -i -X POST \
  'http://rabbitmq.example:15672/js/oidc-oauth/token-endpoint/<resource-server-id>' \
  --data 'grant_type=client_credentials&client_id=ostorlab-nonexistent&client_secret=ostorlab-nonexistent&scope=ostorlab-nonexistent'
curl -s -i -X POST \
  'http://rabbitmq.example:15672/js/oidc-oauth/token-endpoint/<resource-server-id>' \
  --data 'grant_type=password&client_id=ostorlab-nonexistent&client_secret=ostorlab-nonexistent&scope=ostorlab-nonexistent&username=ostorlab-nonexistent&password=ostorlab-nonexistent'
```

A fixed release answers both probes locally with
`400 {"error":"unsupported_grant_type"}`. Because a provider can return the same
body for both grants, two such answers are inconclusive rather than proof of a
fix — only a provider OAuth error (`invalid_client`, `invalid_grant`, ...) or a
token document on either probe confirms the anonymous relay. A vulnerable
release forwards the request and returns the provider's answer.

## What should I do after a finding?

Upgrade RabbitMQ to 4.4.1, 4.3.8 or 4.2.13. Until then, place authentication in
front of the management port or remove `management.oauth_client_secret` to
disable the proxy. Rotate the configured client secret, review identity-provider
token issuance for unexpected requests from the management origin, and revoke
unexpected tokens. The flaw permits use of the confidential-client identity;
the probe does not establish that the secret itself was disclosed.
