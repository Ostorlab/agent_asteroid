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
