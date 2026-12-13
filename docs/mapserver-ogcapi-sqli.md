# MapServer OGC API Features feature-id SQL injection (GHSA-4jrx-3wx7-6pm4)

**MapServer 8.0 through 8.6.6, built with OGC API Features (`-DWITH_OGCAPI`), concatenates the `items/{featureId}` path value into the native OGR SQL predicate when a layer has no mapfile `FILTER`. On an OGR layer backed by PostgreSQL/PostGIS, SpatiaLite or GeoPackage, an unauthenticated client can inject a SQL predicate and read rows outside the service's filter semantics (CWE-89; CVSS 3.1 9.8).**

## Which versions are affected?

Affected builds are MapServer 8.0 through 8.6.6 with OGC API Features enabled. The layer must be an OGR layer whose data source dialect is PostgreSQL/PostGIS, SpatiaLite or GeoPackage, and the layer must not define a mapfile `FILTER`. The fix is in **MapServer 8.6.7**.

The same 8.6.7 release fixes the MSSQL `PropertyIsLike` literal SQL injection ([GHSA-5w5w-2385-fggq](https://github.com/MapServer/MapServer/security/advisories/GHSA-5w5w-2385-fggq)), the `mode=itemquery` path, and the other fixes listed in the [8.6.7 release notes](https://github.com/MapServer/MapServer/releases/tag/rel-8-6-7). This detector exercises the OGC API Features path, not the MSSQL `PropertyIsLike` path or the classic `mode=itemquery` path.

## How does the injection work?

`src/mapogcapi.cpp` copies the matched `featureId` path value into `filter.string` and sets `filter.type` to `MS_STRING`. When the layer has no mapfile `FILTER`, `src/mapogr.cpp` builds a native SQL predicate by quoting the layer's feature-id column and the request value, then concatenating them. A value such as `zzz' OR 1=1 OR '1'='1` closes the literal and adds a predicate that is true for every row, so the single-item endpoint returns a feature that the requested id does not name.

## How does the 8.6.7 fix work?

MapServer 8.6.7 escapes the filter item and string in `src/mapogr.cpp`, `src/mapmssql2008.c` and `src/maporaclespatial.c`. In the OGR path, `mapogr.cpp` doubles single quotes — and backslashes where the dialect treats them as escape characters — before embedding the value in the literal; `mapmssql2008.c` and `maporaclespatial.c` receive the matching escape for their dialects. An injected value such as `zzz' OR 1=1 OR '1'='1` stays a string and returns no feature.

## How does the detector verify the exposure?

1. Attribute MapServer from the CGI error page at the `mapserv` segment (`<TITLE>MapServer Message</TITLE>`, `msCGILoadMap()` or `loadParams()`), probed first and sufficient on its own, or from `{base}/ogcapi/api?f=json` when it is a valid OpenAPI 3 document with a `/collections` path and a `servers` URL naming `mapserv` or `mapserver`.
2. Read `{base}/ogcapi/collections?f=json` and take up to two collection ids.
3. For each collection, request `items/{id}?f=json` with a random id. A feature for that id means the endpoint is a catch-all and is not reported.
4. Request a quote-bearing id (e.g., `zzz'`). A feature for that id means the value was not compared as an opaque string — the endpoint normalizes, strips, or otherwise processes the quote — so the naive predicate concatenation this detector tests does not hold there, and the endpoint is not reported.
5. Request the true predicate `ostorlab<random>' OR 1=1 OR '1'='1`; it must return a GeoJSON feature.
6. Request the false predicate `ostorlab<random>' AND 1=2 AND '1'='1`; it must not return a feature.

Only anonymous GETs are sent. The finding confirms predicate injection and a row read; no data is modified, no credential is used, no other table or collection is queried, and no specific secret is extracted.

## How was the detector validated?

The vulnerable side is a **real MapServer 8.4.0** CGI binary from the Debian `cgi-mapserver` package, built with OGC API Features enabled (`SUPPORTS=OGCAPI_SERVER` — the Debian build of the same `-DWITH_OGCAPI` capability) and backed by a local PostgreSQL 17 + PostGIS 3.5 table. Against it, the random id returned `404 NotFound`, the true predicate returned `200` with a GeoJSON feature, and the false predicate returned `404`; the detector reported one CRITICAL finding. The vulnerable SQL trace was `... WHERE ("id" ~ 'ostorlab9f3c' OR 1=1 OR '1'='1') ...`, the detector's own true-predicate payload prefix.

The fixed side is a protocol-faithful shim over the same real binary that doubles single quotes in the item id before invoking MapServer, reproducing the quote-escaping half of the 8.6.7 fix (the injected payloads contain no backslashes). Against it, the true predicate stayed a literal: the endpoint returned `404` and the detector emitted nothing. The full 8.6.7 build was not available in the sandbox, so the fixed side is **mock-validated** and real-8.6.7 validation remains pending.

The packaged test suite adds Python OGC API fixtures for six curated scenarios and ten unit tests (16 tests total):

- **Curated:** vulnerable, fixed, lookalike (serves the same OGC API shape without executing the injected predicate), catch-all, proxied-document and non-OGC-API-path.
- **Unit:** scanned-path (base derived from the scanned URL carrying the OGC API root), accept/check (three cases), bare-origin accept, probe-confirmed accept (the gate passes on the probe result alone), CGI-only attribution, OpenAPI-only attribution, fixed-fixture positive control (the fixed fixture still returns the feature for an existing id, proving the fixed TN is not vacuous) and truncated-feature (a feature body larger than the bounded item read).


```sh
python -m pytest tests/exploits/mapserver_ogcapi_sqli_test.py
```

Conclusive on the curated cases: **TP 2 / TN 4 / FP 0 / FN 0 / inconclusive 0**. These are development fixtures, not a production false-positive rate; independent held-out evaluation is pending.

## What are the detection limitations?

- A deployment that proxies the OGC API document and renames the CGI binary — so the document names neither `mapserv` nor `mapserver` and the CGI error page is unreachable — is not attributed.
- A layer with a mapfile `FILTER` does not take the vulnerable branch and is not reported.
- The MSSQL `PropertyIsLike` path (GHSA-5w5w-2385-fggq) and the classic `mode=itemquery` path are not exercised; this detector covers the OGC API Features path.
- A reverse proxy that blocks `items/` or validates feature ids hides the probe.
- A non-default collection path or a deployment whose item endpoint requires extra query parameters is not discovered.
- A server that returns a feature for any id (catch-all) is rejected, even if it is otherwise affected.
- Network errors, timeouts, oversized bodies and malformed JSON are inconclusive.

## Why is there a MapServer fingerprint?

The MapServer CGI error page is identified by its own stack markers — `<TITLE>MapServer Message</TITLE>`, `msCGILoadMap()` and `loadParams()` — so the companion WhatWeb plugin `plugins/mapserver.rb` matches those concrete markers on the landing response. It was validated with WhatWeb 0.5.5 against the real 8.4.0 CGI and the public 8.6.7 demo; `example.com` and the OGC API JSON landing did not match. Version extraction is a gap: the error page does not advertise the release, and the OGC API document's `info.version` is the OGC API version, not MapServer's. The detector reads the OGC API endpoint itself, so the finding does not depend on the fingerprint.

## Run the check

```shell
oxo scan run --install --agent agent/ostorlab/asteroid \
  link --url https://maps.example.com/cgi-bin/mapserv/localdemo/ogcapi
```

This detector has no CVE id — GHSA-4jrx-3wx7-6pm4 has none assigned — so it cannot be selected via the CVE list and runs in any normal scan of an http/https target. The probe is sent to the standard OGC API roots (`{base}/ogcapi/api?f=json`), so a bare-origin IP/domain asset is probed there just like an explicit `mapserv` URL. The README's [Run selected CVEs](../README.md#run-selected-cves) section covers the general syntax.

## References

- [GHSA-4jrx-3wx7-6pm4](https://github.com/MapServer/MapServer/security/advisories/GHSA-4jrx-3wx7-6pm4)
- [GHSA-5w5w-2385-fggq](https://github.com/MapServer/MapServer/security/advisories/GHSA-5w5w-2385-fggq)
- [MapServer 8.6.7 release](https://github.com/MapServer/MapServer/releases/tag/rel-8-6-7)
- [MapServer OGC API Features documentation](https://mapserver.org/ogc/ogc_api.html)
