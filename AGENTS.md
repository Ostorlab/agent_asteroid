# Agent instructions

## HTTP redirects in detections

HTTP read and fingerprint detections follow at most two redirects (301, 302,
303, 307, 308) and report the finding on the host that finally served the page.
Any other status, including other 3xx codes, is returned as the final response.

- Fetch with `defensive_http.send_following_redirects(self.session, url, timeout=...)`.
  It follows up to `MAX_REDIRECT_HOPS` (2) redirects, one anonymous GET per hop,
  and never reads redirect bodies. It returns `None` past the hop limit, or when
  `Location` is missing, malformed, or not http(s). The caller closes the
  response.
- Report on the serving host: build the target with
  `defensive_http.target_from_url(response.url)` and pass it to
  `self.create_vulnerability(...)`. When it differs from the scanned target, say
  in the technical detail which URL served the evidence and which one redirected.
- Do not follow redirects when:
  - the redirect itself is the signal: default credential and authentication
    bypass checks (a redirect to a login page means "not vulnerable");
  - the redirect itself is the signal: open redirect checks;
  - the exploit request is not GET;
  - the check is non-HTTP.

  For the HTTP cases above, send one request with `send_anonymous`, which never
  follows redirects, or pass `allow_redirects=False` to a `self.session` call.
  Add a comment stating why.
- Tests for a detection that follows redirects cover:
  - a cross-host redirect reported on the final host;
  - a third redirect returning no finding;
  - a missing `Location` returning no finding.

### Version and banner readers

A redirect is not evidence that a product or version is absent. A fingerprint
detection that reads a product release from a response header (`Server`,
`X-Powered-By`, `MicrosoftSharePointTeamServices`, `X-OWA-Version`, ...) must
read that header from the final serving response, never treat the redirect
itself as "no banner".

- Call the shared reader with `follow_redirects=True`; keep the non-following
  default only for callers where the redirect itself is the signal.
- Return `None` on `response.is_redirect` only when the redirect is the signal.
  For a banner reader this silently discards every host that canonicalises
  `https://host/` to another path, hostname or scheme. Read the final serving
  response before deciding whether a version banner is present.
- Build the finding with `defensive_http.target_from_url(banner.origin)` so the
  asset is the origin that served the evidence, and name both origins in the
  technical detail.
- When the prerequisite is TLS-only (TLS ALPN for nginx or mod_ssl), reject a
  cleartext serving origin explicitly and comment why. When a cleartext hop
  still counts (`Upgrade: h2c` for mod_http2), accept it only when the header
  is present.
- Every banner reader that starts following redirects needs the cross-host
  redirect test above, plus a test that a redirect to a host without the
  expected header produces no finding.

## Public data hygiene

Use synthetic examples in committed files, PR descriptions, review comments,
logs, screenshots and validation reports. Use reserved `.example` or `.invalid`
domains and documentation-only IP addresses for asset examples. Never publish
real customer or third-party asset identifiers, scan output, or response evidence
that links an identifiable asset to a vulnerability. Keep private scan evidence
in approved private systems; describe the general failure mode in public.
