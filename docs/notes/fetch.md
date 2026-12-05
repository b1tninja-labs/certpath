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
registries; the live IANA registry is the authority, `src/addr.rs` is RFC 6890 plus RFC 9637), RFC 4516 other than section 2
(read for the LDAP plan below; no LDAP is fetched), RFC 4511 and RFC 4523 (status only).

Read 2026-12-05 for the caIssuers work (`docs/notes/pathbuild.md` has RFC 4158): RFC 5280 4.2.2.1 (all), RFC 5652 3, 5.1, 5.2,
10.2.2, 10.2.3, RFC 5272 2 (the "certs-only" response; RFC 2797, which RFC 5280 names, is OBSOLETE, obsoleted by RFC 5272,
whose replacement is RFC 10002: not read), RFC 4516 2.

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

The delegated or indirect CRL (a `cRLIssuer` in the point): the pointers carry the flag and `select` matches such a CRL by the
same scope rules. The issuer path that `CrlInput::delegated` needs is path building (`certpath::path_build`), done by the fetching
package (below, "Indirect CRLs"); before 2026-12-05 `fetch_and_check` handed every CRL over as `by_ca` and an indirect one was
fetched and then refused by the checker (hard failure: a gap, not a silent pass).

## The extras package

| Module | What | Where it is written down |
|---|---|---|
| `url` | `http` and `https` URLs: `certpath::names::uri::normalize` for the syntax (RFC 3986), IDNA2008 hosts, default port and empty path; userinfo refused (RFC 9110 4.2.4 paragraph 4); fragment dropped; `resolve` is RFC 3986 5.2.2 with 5.2.3, checked on the 5.4 examples | `tests/url.rs` |
| `addr` | `is_global`: the RFC 6890 tables (2.2.2, 2.2.3) with RFC 9637 3fff::/20; IPv6 addresses that embed IPv4 (mapped, NAT64, 6to4) are judged by it; multicast and everything outside `2000::/3` refused; 6to4 relay anycast (global in the table, deprecated) refused | `tests/url.rs` |
| `http` | the client | below |
| `crl` | fetch a CRL, content type, PEM refused, caps, freshness, cache keyed by URI | below |
| `ocsp` | request, GET and POST, responder URLs, exchange | below |
| `check` | `fetch_revocation`, `fetch_and_check` | below |
| `cms` | the "certs-only" CMS message: the certificates of a degenerate `SignedData`, BER or DER | below, "caIssuers" |
| `issuers` | the `id-ad-caIssuers` locations, fetching one, and filling the gaps of a pool | below, "caIssuers" |
| `build` | `fetch_and_build_and_check` | below |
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

Not built: LDAP URIs (`CrlError::Ldap`, below), FTP (`CrlError::Ftp`, refused for good); the CRL and OCSP exchange over `https`
needs a `TlsConnector` the caller builds; an OCSP responder's own revocation (the core's `ocsp.md` gap); persistent connections
and HTTP/2; response caching by `Cache-Control`; following the `authorityInfoAccess` extension of a CRL (RFC 5280 5.2.7: its
`caIssuers` locations are certificates of the CRL issuer; `FetchOptions::crl_issuers` is where they are taken from instead).

### `https`

`TlskitConnector::new(|host| authenticator)`: tlskit's `tls::Client` (TLS 1.2 and 1.3 by its default configuration) driven by
tlskit-io's blocking `TcpDriver`, with the operating system's entropy and the monotonic clock. The authenticator is the trust
decision, made per connection and given the host name; nothing is trusted by default. The loopback tests run a tlskit server
with an opaque certificate and an authenticator that accepts or rejects: they show the two agree and that the caller's decision
is honoured, not that a real server's certificate is validated (`AGENTS.md` invariant 10: no third-party peer in the dev set).
A response cut without `close_notify` is read as the end of the stream; the HTTP framing (a length, the last chunk) and the DER
structure of a CRL or OCSP response then say whether it was complete.

## caIssuers: certificates for the pool (2026-12-05)

Owner goal, first item: path building from `authorityInfoAccess` `id-ad-caIssuers` (RFC 5280 4.2.2.1; RFC 4158 6.3: "strongly
encouraged to support AIA, especially the HTTP transport"). The search is `certpath::path_build` in the core
(`docs/notes/pathbuild.md`); the fetching is `extras/certpath-fetch`:

- **What comes back is untrusted data and only enters the pool.** The URL was chosen by the issuer of a certificate that is not
  yet validated, and the server answers as it likes. A fetched certificate is never an anchor (the test
  `build::a_fetched_certificate_is_never_a_trust_anchor` builds the attack: the leaf's location serves a chain to a root with
  the anchor's name and another key; with no anchor of that name the path ends in a dead end that says "self-signed and not an
  anchor", and with the real anchor the signature is rejected at the first certificate). Every signature of every fetched
  certificate is checked by `certpath::validate` from the anchor, like any other. RFC 4158 8.1 paragraph 1 is why the anchors are
  the only data that needs protecting; this package never writes one.
- **`cms::certificates_of`** reads the "certs-only" message of RFC 5280 4.2.2.1 paragraph 13 and 14 (MUST accept the single
  certificate, SHOULD accept the message; "BER or DER encoded"). RFC 5652 is the syntax: `ContentInfo` (3), `SignedData` (5.1),
  the degenerate case (5.2 paragraph 8: no signers, `id-data`, the content omitted), `CertificateChoices` and `CertificateSet`
  (10.2.2, 10.2.3). Only the degenerate message is read, and a message with signers or content is refused as `NotCertsOnly`
  rather than half-read. The X.509 members are returned as encoded in the message; `extendedCertificate`, the attribute
  certificates and `other` are skipped and counted, `crls` ignored; at most 64. The reader is berkit's BER mode (definite and
  indefinite lengths, nesting limited to 12). Evidence: three messages OpenSSL 3.5.6 wrote (`tests/data/caissuers/gen.sh`), a
  hand-built BER one with indefinite lengths, refusals for every structural fault, every truncation and byte flip.
- **`issuers::fetch_issuers`** fetches one URI with the HTTP client (address policy, redirects, size cap 1 MiB, status 200
  only). The body is a certificate if it reads as one (`x509kit::read_with`), else a certs-only message; **the content decides**
  (paragraph 15: "should not depend solely on the presence of the correct media type"). The types accepted
  (`application/pkix-cert`, `application/pkcs7-mime` as RFC 5280 names them, and `application/x-pkcs7-mime`,
  `application/x-x509-ca-cert`, `application/octet-stream` as servers use) are a filter on what is not a certificate at all
  (`text/html` with a 200 and an error page), and a response with no type is allowed unless the caller says not. PEM is refused
  whatever the type says: paragraph 13 says DER.
- **`issuers::fetch_issuer_pool`** decides which gaps to ask about: for each certificate whose issuer is neither an anchor nor a
  known certificate (a candidate whose `subjectKeyIdentifier` differs from the certificate's `authorityKeyIdentifier` does not
  count as the issuer, so a decoy in the pool does not stop the lookup: RFC 4158 5.3 makes identifiers hints for the search, not
  for this) and which is not self-issued, ask the locations in order until one gives a certificate whose subject is that issuer,
  and repeat for what came back; budgets: 4 rounds, 16 URIs, 64 certificates in the pool, each URI once by its normalized text.
  It does **not** fetch when the issuer's name is known: a pool certificate of the right name and the wrong key (no identifiers
  to tell) is tried by the search, and if it fails the location is not consulted. That is the one gap of this version
  (a cross-certificate for an anchor's name is the same case); `PoolOptions` has no "always" mode yet.
- **`build::fetch_and_build_and_check`** is the convenience of the owner's list: pool, search, per candidate path the
  revocation information of that path (`fetch_and_check`) and the validation. It returns what it owns (the path as DER, the
  failure, the fetched certificates and CRLs, the events), because the policy output of `validate` borrows the fetched
  certificates; a caller who wants the `Output` calls `validate` again on `BuildChecked::path`, or composes the pieces as the
  command line does.

The events of the pool (`IssuerEvent`) record what was asked and why it failed, with no copy of anything a server sent.

## Indirect CRLs (2026-12-05)

RFC 5280 5.2.5 and 6.3.3 (b) (1), (f) are the core's (`crl::a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it`);
what was missing was the fetch side. Now, in `fetch_revocation` and `fetch_and_check`:

- the CRL is fetched from the point as before, and **classified**: an indirect CRL is one fetched from a distribution point that
  names a `cRLIssuer` (`Fetched::via_crl_issuer`) or that asserts `indirectCRL` in its `issuingDistributionPoint`. It is the
  CA's own for a certificate when its issuer is that certificate's issuer (a CA may assert indirectCRL on its own CRL); it is
  another's otherwise. `Fetched::origins` records for which certificate each CRL was fetched, so a CRL can be the CA's own for
  one and another's for a second;
- for another's, a **path from the anchor to the CRL issuer** is built by `certpath::path_build` (at most 8 candidate paths,
  depth 8, `validate` without revocation as `try_path`: the checker checks revocation) from `FetchOptions::crl_issuers` and the
  certificates of the path being checked, and the CRL goes to the checker as `CrlInput::delegated(der, path)`;
  `fetch_and_build_and_check` offers its whole pool as `crl_issuers` when the caller gives none;
- the revocation information of that issuer path is fetched too (the core validates the path with a nested checker over the
  same CRLs, 6.3.3 (f)), two levels deep (the core's own depth is three);
- when no path is found the CRL is withheld (`Fetched::refused_indirect`, `Event::CrlIssuerUnknown`) and the status stays
  unknown: hard failure by default. Fail closed: a hostile server cannot make a CRL count by being named. The cases tested:
  a CRL at the signer's point that does not assert `indirectCRL`, another issuer's CRL substituted, junk, a signer not
  certified from the anchor, one whose certificate expired, one without `cRLSign` (RFC 10007), one that is itself on the root's
  CRL, and the signer's own pointer that cannot be had.

**Provenance of the fixtures:** the indirect CRLs are built with the repository's test writer
(`tests/support/crl_builder.rs`). OpenSSL's `openssl ca -gencrl` can set `indirectCRL` through `crl_extensions`
(`issuingDistributionPoint`) but cannot write the `certificateIssuer` entry extension that attributes an entry to another CA's
certificate, which is the case that matters, so no OpenSSL oracle exists for the whole; the CRL parsing and the signature are
the core's, which has OpenSSL-built CRLs for the direct case (`docs/notes/oracles.md`).

## LDAP and FTP: the decision and the plan (2026-12-05)

RFC 5280 names `ldap` URIs for CRLs (4.2.1.13 paragraph 5) and `caIssuers` (4.2.2.1 paragraph 12, 17: at least one location
SHOULD be an HTTP or LDAP URI), and `ftp` for both. Decision:

- **FTP is refused for good** with a typed reason (`CrlError::Ftp`, `IssuerError::Ftp`, whatever the case of the scheme, nothing
  sent): an unauthenticated FTP data connection chosen by a certificate is the worst address-policy case (a second connection to
  a server-named address, PORT and PASV), and RFC 5280 asks for HTTP or LDAP at least (4.2.2.1 paragraph 17).
- **LDAP is not built in this change**, as a typed refusal (`CrlError::Ldap`, `IssuerError::Ldap`) with an open row
  (`ROADMAP.md` M11, stub `certpath-fetch/ldap::an_ldap_url_is_searched_anonymously_and_the_der_values_of_its_attributes_are_read`).
  It is more than a day's work done properly: a BER writer for the `LDAPMessage` envelope, `BindRequest` and `SearchRequest`, a
  reader for `BindResponse`, `SearchResultEntry`, `SearchResultDone` (and referrals, which must be refused, not followed), the
  URL of RFC 4516 with percent-decoding and the extension rule (a critical unknown extension means the URL is not processed),
  a mock LDAP server with hostile responses (overlong lengths, endless entries, wrong message ids, a result code per error),
  mutation checks, and a reading of RFC 4511 (4.1.1 to 4.5.3) and RFC 4523 that this change did not have time for.
- **The plan.** Feature `ldap` of `extras/certpath-fetch`, off by default, no new dependency (berkit's BER). `ldap_url::parse`
  (RFC 4516 2 and 3: default scope `base`, default filter `(objectClass=*)`, attributes as given; any other filter than the
  default or an extension that is critical is refused with a typed reason, so no RFC 4515 filter parser is needed); `ldap::search`
  over the client's `connect` (the same address policy, so a certificate cannot point it at the host's network; port 389; no
  StartTLS and no `ldaps`, which is no LDAP URL scheme: the data is public and signature-checked, as for HTTP); an
  anonymous simple bind (version 3, empty name and password), one search with `sizeLimit` and `timeLimit` set, `derefAliases`
  never, `typesOnly` false; entries decoded for the requested attributes only; the values are DER, read with
  `x509kit::read_with` or `read_crl_with` and handed to the same paths as the HTTP ones (`cACertificate;binary` a certificate,
  `crossCertificatePair;binary` a `CertificatePair` whose `forward` and `reverse` members are certificates, RFC 4523;
  `certificateRevocationList;binary` and `deltaRevocationList;binary` CRLs); caps on the message length (the BER header
  is read before the body), on the entries (16) and values (64), a total deadline; a result code other than success, a
  referral, an unsolicited notification and an unexpected message id are errors. Tests: a loopback LDAP server in
  `tests/support`, hostile as the HTTP ones are. The row's effort is M.
