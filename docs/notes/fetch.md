# Fetching revocation information: `certpath::crl_select` and `extras/certpath-fetch`

Written 2026-12-05. Owner goal (2026-12-05): full standards compliance, first-party, in priority order; backlog B4 of
`ROADMAP.md` M11 is "CRL fetching and delta selection". The core stays I/O-free (`AGENTS.md` invariant 7), so the work is in
two places: the part that needs no I/O is in the core, `src/crl_select.rs`; the I/O is the extras package
`extras/certpath-fetch` (own `Cargo.toml` with an empty `[workspace]`, like `extras/certpath-tlskit`; first-party path
dependencies only: `certpath`, `x509kit`, `berkit`, and, behind the cargo feature `https`, `tlskit` and `tlskit-io`; the tests
also use `certpath-tlskit` for real signatures and digests). `docs/notes/mutations-fetch.md` has the mutants.

## What was read (primarysource, 2026-12-05)

RFC 5280: 4.2.1.13 and 4.2.1.15 (the pointers), 4.2.2.1 (authorityInfoAccess, `id-ad-ocsp` is `{ id-ad 1 }`), 5.2.4 (delta CRL
combination, paragraphs 7 and 23), 5.2.6 (freshestCRL in a CRL), 6.3.3 (the whole algorithm, steps (a) to (l) and paragraph
35), 8 (paragraphs 18 and 19). RFC 2585 4 (`application/pkix-crl`). RFC 6960 4.1.1, A.1, A.2. RFC 9919 3.1.1, 6, 8.7 (RFC 9919
obsoletes RFC 5019). RFC 9654 2.1 (the nonce). RFC 4648 4, 5, 10. RFC 3986 5.2.2, 5.2.3, 5.4. RFC 9110 4.2.4, 7.2, 8.3.1, 10.2.2,
12.5.3, 15.4. RFC 9112 2.2, 3, 4, 5, 6.3, 7.1. RFC 6890 2.2.2 and 2.2.3, RFC 9637 6.

Not read: RFC 9110 sections other than those listed (methods 9, caching 3.x of RFC 9111, authentication 11), RFC 9112 9 (connection
management: one request per connection and `Connection: close` are all this client does), RFC 8190 (updates RFC 6890's
registries; the live IANA registry is the authority, `src/addr.rs` is RFC 6890 plus RFC 9637), RFC 4516 (LDAP URLs: no
LDAP is fetched).

## Two corrections of the brief

- **The GET form is base64, not base64url.** The brief said "GET form with base64url-encoded request". RFC 6960 A.1 paragraph 3 says the URL-encoding of
  the base-64 encoding and RFC 9919 6 paragraph 2 is explicit: base64 as RFC 4648 section 4 (the standard alphabet, with
  padding), then URL-encoded as RFC 3986 says; its example shows `%2F` and `%3D%3D`. `ocsp::base64` and `percent_encode` do
  that; the test `certpath-fetch/ocsp_request::the_get_url_is_the_example_of_rfc_9919_6` decodes the RFC's example and encodes
  it back to the same URL, and OpenSSL's own responder decoded these GETs (`docs/notes/oracles.md`).
- **The 255 octets are the whole URL.** RFC 6960 A.1 says requests that are under 255 bytes after encoding MAY be
  sent with GET. RFC 9919 6 paragraph 1 (which obsoletes RFC 5019) counts the total: the scheme with its delimiters, the server
  name and the base64 request; it says 255 or fewer MUST be a GET, larger ones SHOULD be a POST.
  `Transport::Auto` follows RFC 9919: the length of the normalized URL (default port removed) is compared with 255 (the tests
  pin 255 and 256 exactly). `Transport::Get` and `Post` force a method.

## The core: `crl_select`

`pointers(cert)` lists the URIs of `cRLDistributionPoints` (complete CRLs) and `freshestCRL` (delta CRLs) in encoded order,
each with its kind, its source, the index of its distribution point, whether the point has `reasons` and whether it has a
`cRLIssuer`; the names of one point are routes to one CRL (4.2.1.13 paragraph 3). `crl_pointers(crl)` gives the delta CRL
URIs of a complete CRL's own `freshestCRL` (5.2.6; `reasons` and `cRLIssuer` are not meaningful there and are reported
false; a delta CRL has none: the extension MUST NOT be in one). A point with no URI (a `directoryName`, a relative name, only a
`cRLIssuer`) is counted in `points_without_uri`. An extension that is unparsed or does not decode is `Error::Unreadable`,
never "no pointers" (fail closed, invariant 5).

`select(pool, cert, time, options)` takes CRLs in any order and, for each distribution point of the certificate (one entry
for the assumed distribution point of 6.3.3 paragraph 35 when it has none), chooses the complete CRL and the delta CRL
and says what is missing:

- the candidates are the complete CRLs in scope by 6.3.3 (b) (the very function `CrlChecker` uses, `crl::in_scope`, which
  this work extracted from `Run::one_crl` without changing its behaviour), issued (`thisUpdate <= time`), with a `nextUpdate`
  and without `removeFromCRL` entries (the same refusals as the checker);
- a current CRL is preferred to an expired one, then the higher `cRLNumber`, then the later `thisUpdate`;
- a delta is wanted when `use-deltas` is set and the certificate or the chosen complete CRL has a `freshestCRL`
  (6.3.3 (a) (1) (i), (2)); it must combine by 5.2.4 paragraph 7 (`crl::delta_matches`, also extracted) and be current, the
  one with the latest `thisUpdate` wins (5.2.4 paragraph 23);
- `Missing::CompleteCrl`, `CompleteCrlExpired`, `DeltaCrl`, `DeltaCrlExpired` are what the caller fetches. An expired complete CRL
  is reported only when no current delta can bring it up to date (6.3.3 (a) (1) (i) against (ii)); with a wanted delta both
  are reported, complete first.

It verifies no signature. A CRL chosen here can still be refused by the checker (its signature, the issuer's `cRLSign`, an
issuer path); `CrlChecker` looks at every CRL it is given, so a caller hands it the whole pool, and
`what_the_selection_says_is_missing_is_what_the_checker_cannot_decide_without` shows the two agree on what is missing.
`Selection::used` is the minimal set.

Not built: the delegated or indirect CRL (a `cRLIssuer` in the point). The pointers carry the flag, `select` matches such a CRL
by the same scope rules, and a caller who fetches one has to give `CrlInput::delegated` an issuer path, which is path building.
`fetch_and_check` hands every CRL to the checker as `by_ca`, so an indirect CRL is fetched and then refused by the checker (hard
failure); a gap, not a silent pass.

## The extras package

| Module | What | Where it is written down |
|---|---|---|
| `url` | `http` and `https` URLs: `certpath::names::uri::normalize` for the syntax (RFC 3986), IDNA2008 hosts, default port and empty path; userinfo refused (RFC 9110 4.2.4 paragraph 4); fragment dropped; `resolve` is RFC 3986 5.2.2 with 5.2.3, checked on the 5.4 examples | `tests/url.rs` |
| `addr` | `is_global`: the RFC 6890 tables (2.2.2, 2.2.3) with RFC 9637 3fff::/20; IPv6 addresses that embed IPv4 (mapped, NAT64, 6to4) are judged by it; multicast and everything outside `2000::/3` refused; 6to4 relay anycast (global in the table, deprecated) refused | `tests/url.rs` |
| `http` | the client | below |
| `crl` | fetch a CRL, content type, PEM refused, caps, freshness, cache keyed by URI | below |
| `ocsp` | request, GET and POST, responder URLs, exchange | below |
| `check` | `fetch_revocation`, `fetch_and_check` | below |
| `https` (feature) | `tls::Client` over tlskit-io's `TcpDriver` on the same `TcpStream` | below |

### The HTTP client

One request per connection, `Connection: close`, `Accept-Encoding: identity`, `Host` as the URL's authority (RFC 9112 3.2
paragraph 5, the port only when not the default), `User-Agent`, `Accept`; no cookies, no authentication, no proxy, no
`Expect`, no conditional request, no range. The head is read as octets (RFC 9112 2.2). Fail-closed choices where the text leaves
room: a bare LF is refused though 2.2 paragraph 3 allows it; whitespace before the colon is refused (5.1 paragraph 2 asks it
of servers and proxies; a client may); `HTTP/1.0` and `HTTP/1.1` are the versions; an obsolete line fold is replaced by a
space (5.2 paragraph 6 requires that of a user agent); the reason phrase is not read (4 paragraph 9). Framing is 6.3: both
`Transfer-Encoding` and `Content-Length` refused (paragraph 3), equal repeated values accepted (paragraph 5), `chunked` only
(7.1; sizes are parsed in 64 bits and a size is checked against the body cap before any octet of it is read; extensions are
ignored and bounded; trailers are bounded in number and size), else delimited by the close, where a reset after data counts as a
close and the declared length says whether it was enough. 1xx interim responses are skipped up to four, a 101 is an error; 204
and 304 have no body. `Content-Encoding` other than `identity` is refused.

Limits (`http::Limits`, defaults): head 16 KiB, 64 fields, body 16 MiB (callers lower it), redirects 5, connect 10 s, each read or
write 10 s, whole exchange 30 s. The total deadline is what stops a slow loris, one octet at a time. Redirects (RFC 9110 15.4):
301, 302, 303, 307, 308 with exactly one `Location`, resolved by RFC 3986; the default is the same scheme only; `AllowUpgrade`
adds http to https; https to http is never followed; a URL already visited is a loop; a POST is only repeated for 307 and 308.
Every URL, redirect targets included, goes through the address check.

### Address policy (security consideration)

The URL of a CRL or an OCSP responder is chosen by whoever issued the certificate, and the certificate is not yet trusted
when it is read: this is the first point at which untrusted input makes the validator open a connection. A pointer to
`http://169.254.169.254/`, `http://localhost:6379/` or a private host makes the validator a request forger on its own
network (server-side request forgery), and the CRL fetch is a blind probe. RFC 5280 8 paragraph 18 asks implementers to be aware that these extensions can point at malicious
code and to validate what is retrieved; the CRL is parsed as a CRL and signature-checked by the core, the response size is capped, and
the address policy is the part that RFC does not say. Default: connect only to addresses that are globally reachable
(`addr::is_global`); a name is refused when **any** address it resolves to is not (DNS rebinding that mixes answers), the
check is on the resolved addresses, not the text (so `2130706433` and other forms `getaddrinfo` reads are caught), and the
connection goes to the address checked, no second resolution. `Config::allow_non_global` allows everything, and
`Client::with_address_filter` replaces the rule (for a caller who must reach one internal CA host). The tests of this package set
`allow_non_global`, because their servers are on the loopback; `the_default_policy_refuses_addresses_that_are_not_globally_reachable`
and `a_certificate_cannot_point_the_client_at_the_hosts_own_network` pin the default.

A second consideration is RFC 5280 8 paragraph 19: a certificate whose revocation information is behind `https` forces a
path validation to fetch the CRL for a path validation, which at worst cannot be resolved. The `https` feature exists for the CAs that
publish only over https, with the caller's authenticator as the trust decision and no default.

### CRLs

`fetch_crl` asks for `application/pkix-crl, application/octet-stream`. RFC 5280 4.2.1.13 paragraph 5 says the URI points to one DER
encoded CRL and the server SHOULD say `application/pkix-crl`; the checks are: status 200; the type (parameters ignored, case
insensitive) is `application/pkix-crl` or `application/octet-stream`; a response with no `Content-Type` is accepted unless
`allow_missing_content_type` is false (a SHOULD); a body that starts with `-----BEGIN` is `Pem`, refused whatever the type;
the body reads as a DER `CertificateList`; the size is at most `max_len` (16 MiB); and, unless `require_current` is false,
`thisUpdate <= time <= nextUpdate` with a `nextUpdate` present (the checker's currency, 6.3.3 (a)). `CrlCache` is keyed by the
normalized URL, serves an entry while its CRL is current at the time asked, is bounded in entries (64) and octets (64 MiB), and
evicts the entry that expires soonest. `Cache-Control` and `Expires` of the response are not read: the CRL's own `nextUpdate`
is the expiry, as 6.3.3 (a) says.

### OCSP

`build_request`: one `Request` (RFC 9919 3.1.1 paragraph 3), `hashAlgorithm` SHA-256 by default (paragraph 4, SHA-1 on request,
paragraph 5) with NULL parameters, the hashes over the DER of the certificate's issuer field and the issuer's
`subjectPublicKey` value without the unused-bits octet (RFC 6960 4.1.1, errata 6166 and 6167), the serial as encoded, no
`requestorName`, no signature, no `singleRequestExtensions`, `requestExtensions` only for the nonce (RFC 9654 2.1: the extension
value is the DER OCTET STRING of 1 to 128 octets; the generated nonce is 32 octets, the minimum RFC 9654 asks of a requester). Nonce
source: `std` has no CSPRNG, so the caller gives one (`NonceSource`); with `https` there is `OsNonce` over tlskit-io's operating
system source. `NoncePolicy::Off` is the default (RFC 9919 5: high-volume clients do not send one so responses are cacheable).
The response: 200, `Content-Type: application/ocsp-response` (RFC 6960 A.2), at most 1 MiB, non-empty; then
`certpath::ocsp::check_response`, whose checks are `docs/notes/ocsp.md`. `responder_urls` reads the `id-ad-ocsp` access locations
that are URIs, in order; an `authorityInfoAccess` that cannot be read is `None`, not "no responder". The responder URL given to
`GET` has `/` appended unless it ends in one (RFC 6960 A.1 paragraph 3: `{url}/{request}`).

### `fetch_and_check`

Per certificate of the path, in order: skip a certificate that skips the status check (`noRevAvail`, `ocsp-nocheck`, RFC 9608 4);
for CRLs, rounds of pointers, selection, fetch (at most `max_rounds` rounds, at most `max_crls_per_certificate` CRLs per
certificate; each URI is tried once), where the URIs of one distribution point are routes to one CRL and the first that gives
a CRL ends the group; for OCSP, each responder until one answer verifies. `FetchOptions::extra_crl_uris` are CRLs to try for a certificate that names
no distribution point (6.3.3 paragraph 35 speaks of "available" CRLs outside distribution points: local configuration, and a CA
whose certificates carry none needs it). Then `certpath::validate` runs with a `CrlChecker` over the CRLs and the verified OCSP records, so
every rule of 6.3 is the core's. **Hard failure is the default** (`MissingInfo::HardFail`: nothing obtained decides nothing
and the path fails with `RevocationUnknown`); `SoftFail` is explicit and never softens a revocation. The events record
what was tried and why it failed, without copying anything a server sent.

Not built: LDAP and FTP URIs (`UnsupportedScheme`); the CRL and OCSP exchange over `https` needs a `TlsConnector` the caller
builds; an OCSP responder's own revocation (the core's `ocsp.md` gap); persistent connections and HTTP/2; response caching
by `Cache-Control`; a CRL issuer path for indirect CRLs (above); fetching `caIssuers` (path building).

### `https`

`TlskitConnector::new(|host| authenticator)`: tlskit's `tls::Client` (TLS 1.2 and 1.3 by its default configuration) driven by
tlskit-io's blocking `TcpDriver`, with the operating system's entropy and the monotonic clock. The authenticator is the trust
decision, made per connection and given the host name; nothing is trusted by default. The loopback tests run a tlskit server
with an opaque certificate and an authenticator that accepts or rejects: they show the two agree and that the caller's decision
is honoured, not that a real server's certificate is validated (`AGENTS.md` invariant 10: no third-party peer in the dev set).
A response cut without `close_notify` is read as the end of the stream; the HTTP framing (a length, the last chunk) and the DER
structure of a CRL or OCSP response then say whether it was complete.
