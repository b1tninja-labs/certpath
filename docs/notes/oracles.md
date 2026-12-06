# Oracles

Written 2026-12-04. certpath has no third-party peer in its dev set (`AGENTS.md` invariant 10), and none can be added.
Two tools were used **once, outside the repository, as oracles**, and their output was captured as data. Neither is a
dependency, and neither is run by any test.

## Git's OpenSSL 3.5.6

`C:\Program Files\Git\usr\bin\openssl.exe` (OpenSSL 3.5.6, 7 Apr 2026) generated the throwaway chains in
`tests/data/chains/*.der` with `tests/data/chains/gen.sh` (a P-256 root, a pathlen-0 CA, an unconstrained CA, CAs with
cA FALSE, no basicConstraints, no keyCertSign, a critical name constraint and a critical policy constraint, leaves
under each, a leaf with a critical and one with a non-critical unknown extension, a second root with the same subject
and another key, and an RSA-2048 root and leaf). ECDSA signatures are not deterministic, so re-running the script
gives different bytes: the committed `.der` files are the fixtures and the script is the record of how they were made.
Every certificate is valid 2026-01-01 to 2036-01-01, serial numbers and subjects are in the script, the keys were
discarded, and nothing in the files is a secret.

`tests/data/chains/oracle.txt` holds `openssl verify -attime 1798761600` (2027-01-01T00:00:00Z) for twelve paths, run
once. What each result established, and where certpath agrees or differs:

| Case | `openssl verify` | certpath |
|---|---|---|
| good chain, RSA chain, pathlen 0 with a leaf, non-critical unknown extension | OK | accepted |
| pathlen 0 with a CA below it | path length constraint exceeded | `PathLength` at index 1 |
| cA FALSE intermediate | invalid CA certificate | `BasicConstraints`, `NotCa` |
| intermediate without basicConstraints (a v3 certificate) | invalid CA certificate | the same |
| keyUsage without keyCertSign | invalid CA, key usage does not include certificate signing | `KeyUsage` |
| critical unknown extension in the leaf | unhandled critical extension | `Extensions` at the target |
| wrong root (same subject, other key) | unable to get local issuer certificate | `Signature`, `SignatureRejected` (certpath is not given a candidate set to search) |
| intermediate with a critical nameConstraints | OK | **refused** (`UnsupportedExtension`) until M6; since 2026-12-04 processed and **accepted**, as the oracle says (`tests/critical.rs`) |
| intermediate with a critical policyConstraints (requireExplicitPolicy 0), leaf without policies | OK (policy checking was not switched on: no `-policy_check`) | since M7 `Step::Policy`, `PolicyRequired` at the leaf: certpath always processes policy; the section below runs OpenSSL with `-policy_check` |

The policy row is a difference since M7 (policy processing is always on in certpath); the name constraint row is now an agreement. OpenSSL's `verify` checks neither names nor policies unless asked.

## Git's OpenSSL 3.5.6, name constraints (`nc`, 2026-12-04)

The same binary generated a second set, `tests/data/chains/nc-*.der`, with `tests/data/chains/gen-nc.sh` (run in an empty
directory outside the repository; the keys were discarded, the signatures differ on every run, so the `.der` files are the
fixtures). One root (`nc-root`), one CA (`nc-ca`) with a critical nameConstraints, and fourteen leaves issued by it, valid
2026-01-01 to 2036-01-01. The CA permits DNS `example.com`, IP `192.0.2.0/24`, email `example.com`, URI `.example.com` and
directoryName `C=US, O=Test`, and excludes DNS `bad.example.com` and IP `192.0.2.128/25`. Every leaf subject is under
`C=US, O=Test` except `nc-leaf-dn-other` (`C=DE`). `tests/data/chains/oracle-nc.txt` holds `openssl verify -attime 1798761600
-CAfile nc-root -untrusted nc-ca <leaf>` for each, run once, with OpenSSL's error code and text. `nameconstraints::
openssl_name_constraint_chains_agree_with_the_oracle` requires certpath's accept or reject to equal OpenSSL's for all 14:

| Leaf | `openssl verify` | certpath |
|---|---|---|
| `dns-ok` (`www.example.com`), `ip-ok` (192.0.2.5), `email-ok` (`user@example.com`), `uri-ok` (`http://a.example.com/x`), `nosan`, `dn-deep` (extra OU, within) | OK | accepted |
| `dns-other` (`www.example.net`), `ip-outside`, `email-sub` (`user@mail.example.com`: a host constraint is not a domain), `uri-bare` (`http://example.com/x` under `.example.com`), `dn-other` (`C=DE`) | error 47 permitted subtree violation | `NameConstraints`, index 1, `NameNotPermitted` |
| `dns-excluded` (`x.bad.example.com`), `ip-excluded` (192.0.2.200) | error 48 excluded subtree violation | `NameConstraints`, index 1, `NameExcluded` |
| `uri-ip` (`http://192.0.2.1/x`) | error 47 permitted subtree violation | `NameConstraints`, index 1, `NameMalformed` (RFC 5280 4.2.1.10 paragraph 6: reject; the reason is more specific) |

Known difference, not exercised by these fixtures: OpenSSL applies a subject `emailAddress` to rfc822Name constraints
whatever the subjectAltName holds; certpath applies it only when there is no subjectAltName, as RFC 5280 4.2.1.10
paragraph 9 words it (`docs/notes/nameconstraints.md`).

## Policy chains (OpenSSL 3.5.6 with `-policy_check`, M7)

`tests/data/chains/gen_policy.sh` (run in an empty scratch directory) built ten small chains with Git's OpenSSL 3.5.6: a
P-256 root; `same` (CA and leaf assert policy A), `map` (the CA asserts A and maps A to B, the leaf asserts B), `any` (the
CA asserts anyPolicy, the leaf A), `require` and `requirea` (the CA asserts A with requireExplicitPolicy 0; the leaf
asserts nothing, respectively A), `dup` (the CA lists A twice), and the two-CA chains `inhmap` (CA1 inhibitPolicyMapping 0,
CA2 maps A to B, leaf B) and `inhany` (CA1 inhibitAnyPolicy 0, CA2 anyPolicy, leaf A). Policies are
`1.3.6.1.4.1.99999.2.{1,2,3}`; certificates valid 2026 to 2036; the keys are discarded and the signatures are not
reproducible, so the committed `.der` files are the fixtures. `tests/data/chains/oracle-policy.txt` holds 44
`openssl verify -attime 1798761600 -policy_check` results (`-explicit_policy`, `-policy`, `-inhibit_any`, `-inhibit_map`
in several combinations), run once, outside any test. The test `policy::openssl_policy_chains_agree_with_the_oracle`
compares certpath's answer row by row.

- Agreement on every row where a policy is named or no explicit policy is required: `-policy A` accepts `same`, `map`, `any`,
  `requirea`; `-policy B` rejects them (the user policy is not in the authority set); `inhmap` and `inhany` reject with an
  explicit policy because the mapping is inhibited, respectively the anyPolicy certificate is ignored; `require` rejects
  (the leaf has no policy); `dup` is rejected by OpenSSL as an invalid policy extension (error 42) and by certpath as
  `DuplicatePolicy`.
- **Explicit policy with no `-policy` (investigated 2026-12-04; OpenSSL's behaviour, not a certpath defect).** With an
  explicit policy required (by `-explicit_policy`, or by the chain's own requireExplicitPolicy) and *no* `-policy`,
  OpenSSL rejects every chain ("no explicit policy", `User Policies: <empty>` printed), including `same`, where RFC 9618
  5.5 gives {A} for user-initial-policy-set any-policy (22 rows of `oracle-policy.txt`). RFC 5280 6.1.1 (c) says the
  user-initial-policy-set "contains the special value any-policy if the user is not concerned about certificate
  policy", and 9618 5.5 (g)(6) intersects only when the set "is not anyPolicy". Re-running the same chains with
  `-policy 2.5.29.32.0` (anyPolicy; `tests/data/chains/gen_policy_any.sh`, `oracle-policy-any.txt`, 24 rows, with
  `-explicit_policy` and with `-inhibit_any` and `-inhibit_map` where they matter) gives OpenSSL's verdict equal to the
  RFC 9618 5.5 answer on every row: `same`, `map`, `any`, `requirea` accepted, `require` (the leaf has no policy)
  rejected, `map` rejected under `-inhibit_map`, `any` under `-inhibit_any`, `inhmap` and `inhany` rejected under an
  explicit policy; `-policy_check -policy 2.5.29.32.0` alone accepts `requirea` and rejects `require`. So OpenSSL
  treats an absent user policy set as the empty set rather than as any-policy; the sentence "`-policy` left out" does
  not mean the RFC's any-policy. certpath's `UserPolicySet::Set(&[])` (an empty set accepts no policy) gives OpenSSL's
  verdict on all 22 rows. No code change. **Not established:** the OpenSSL source was not read here, so which
  function builds the empty set is unverified; the evidence is behavioural, from the 3.5.6 binary. The test
  `policy::openssl_policy_chains_agree_with_the_oracle` now requires, for those 22 rows, that `Any` gives the RFC
  answer and that the empty set gives OpenSSL's; `policy::openssl_names_any_policy_as_the_rfc_any_policy_set` compares
  the 24 anyPolicy rows with OpenSSL directly. Mutation: `UserPolicySet::Any` treated as the empty set fails both.

## Git's OpenSSL 3.5.6: hostname fixtures (M9, 2026-12-04)

`tests/data/chains/hostname/gen.sh` (run once in an empty scratch directory outside the repository, with the same
OpenSSL) made eight self-signed, non-CA P-256 certificates, each trusted by itself, with different `subjectAltName`
sets (`wild`: `*.example.com` and `example.org`; `partial`: `f*.example.net`; `ip`: 192.0.2.1 and 2001:db8::1; `cnonly`:
the subject CN `www.cn-only.example` and no extension; `cnsan`: a CN that differs from its one dNSName; `upper`:
`WWW.Example.COM`; `uri`: `sip://voice.college.example`; `wild2`: `*.*.example.com` and `a.*.example.org`). Keys were
discarded; the committed `hostname-*.der` files are the fixtures. `oracle.txt` holds `openssl verify -attime 1798761600
-CAfile <leaf> -verify_hostname <name> <leaf>` (and `-verify_ip`) for 19 cases, run once and never by a test.
`hostname::openssl_hostname_fixtures_agree_with_the_oracle` requires certpath's accept or reject to equal OpenSSL's, with
wildcards enabled, for all 19 except three, which are certpath refusing what OpenSSL accepts:

| Case | `openssl verify` | certpath |
|---|---|---|
| `*.example.com` against `www.example.com`; `example.org`; `EXAMPLE.ORG`; `WWW.Example.COM` against `www.example.com`; `other.example` against the `cnsan` certificate; IPs `192.0.2.1`, `2001:db8::1` and `2001:0db8:0:0:0:0:0:1` | OK | matched |
| `*.example.com` against `example.com` and `a.b.example.com`; `*.*.example.com` and `a.*.example.org` against `a.b.example.com` and `a.b.example.org`; the CN of `cnsan`; a `sip://` URI entry against a host name; IP `192.0.2.2`, `2001:db8::2`, and `::ffff:192.0.2.1` against `192.0.2.1` | hostname or IP mismatch | `Mismatch` |
| `f*.example.net` against `foo.example.net` and `f.example.net` | **OK** (partial-label wildcards are on by default) | **differs**: `Mismatch`; RFC 9525 6.3 ¶5 allows a wildcard only as the complete left-most label |
| the CN `www.cn-only.example` of a certificate with no `subjectAltName` | **OK** (falls back to the subject CN) | **differs**: `NoSubjectAltName`; RFC 9525 2 ¶9 forbids it |

OpenSSL is an oracle only; it is not a dependency and no test runs it.

## NIST PKITS 1.0.1

Not an oracle but a corpus; see `docs/notes/conformance.md`.

## Git's OpenSSL 3.5.6: revocation fixtures

`tests/data/chains/crl/gen_crl.sh` (run once in an empty scratch directory outside the repository, with the same OpenSSL)
made a P-256 root, an intermediate that signs certificates and CRLs, a good leaf (serial 5), a revoked leaf (serial 6,
`keyCompromise`) and a leaf on hold (serial 7, `certificateHold`), the CRLs of both CAs (`openssl ca -gencrl`, lastUpdate
2026-11-01, nextUpdate 2027-11-01, with a key identifier and a CRL number), and `oracle.txt`, the output of `openssl verify
-attime ...` for nine combinations. Keys were discarded; the `.der` files are the fixtures; re-running gives other bytes.
**OpenSSL is an oracle only**: no test runs it. `tests/crl.rs::openssl_fixtures` stands in for the signature check with a
table of the signatures the files carry (the oracle verified them), so what it shows is that certpath reads OpenSSL's
CRL encoding and decides as `openssl verify` did:

| Case | `openssl verify` (2027-01-01 unless stated) | certpath |
|---|---|---|
| good leaf, `-crl_check_all`, both CRLs | OK | accepted |
| revoked leaf (keyCompromise), on hold (certificateHold) | `certificate revoked` at depth 0 | `Revocation`, index 1, `Revoked` |
| intermediate's CRL only, `-crl_check_all` | `unable to get certificate CRL` at depth 1 | `Revocation`, index 0, `RevocationUnknown` |
| no CRL, `-crl_check` | `unable to get certificate CRL` at depth 0 | `RevocationUnknown` (certpath checks every certificate of the path, so index 0) |
| time 2028-01-01 | `CRL has expired` at depths 0, 1 and 2 | `RevocationUnknown` at index 0 |
| `-crl_check` (leaf only), intermediate's CRL only | OK | **differs**: certpath has no leaf-only mode, it checks the whole path; the case is not mirrored |
| no checking requested | OK | **differs**: a caller that wants no checking passes `AssumeNotRevoked` |

OpenSSL's `-crl_check_all` also checks the trust anchor's own certificate (depth 2) and so needs the root's CRL at
time 2028; certpath's anchor is a name and a key and is never checked.

## Unicode 3.2.0 data and Python's database, for the RFC 4518 preparation (`names::prep`, 2026-12-04)

Run once, outside any test. Python 3.14.3 (`unicodedata` 16.0.0 at module level, **`unicodedata.ucd_3_2_0` at 3.2.0**, the database CPython keeps for its own
`stringprep`; only the 3.2.0 one is an oracle here, the module-level `normalize` is a newer release and is not used).
Unicode files from `https://www.unicode.org/Public/3.2-Update/`, SHA-256 as downloaded:

| File | SHA-256 | Use |
|---|---|---|
| `UnicodeData-3.2.0.txt` | `5e444028b6e76d96f9dc509609c5e3222bf609056f35e5fcde7e6fb8a58cd446` | generator input |
| `CompositionExclusions-3.2.0.txt` | `1d3a450d0f39902710df4972ac4a60ec31fbcb54ffd4d53cd812fc1200c732cb` | generator input |
| `DerivedNormalizationProps-3.2.0.txt` | `bab49295e5f9064213762447224ccd83cea0cced0db5dcfc96f9c8a935ef67ee` | generator cross-check (asserted equal to the computed exclusions) |
| `NormalizationTest-3.2.0.txt` | `c4513869bb7098d19838be4a1fd5d760843c5804bfe03bd6bbb20623ceb6e57d` | conformance (not committed, 2 MB) |
| `CaseFolding-3.2.0.txt` | `370f3d1e79a52791c42065946711f4eddb6d9820726afd0e436a3c50360475a9` | check of B.3 / B.2 |
| `NormalizationCorrections-3.2.0.txt` | `baaf9e087853800dd850f7925420b629b27b686ecf446379a2a3d32bcba2fa35` | read, not used (UnicodeData-3.2.0 already holds the corrected values) |

- **NFKC against `ucd_3_2_0.normalize('NFKC', ...)`** (`tools/nfkc_oracle.py`, committed output `tests/data/nfkc-3.2.0-oracle.tsv`): every
  code point from U+0000 to U+10FFFF except surrogates, one at a time (4238 change under NFKC, every other is its own
  NFKC), and 4000 seeded random strings of 1 to 12 characters drawn from the characters that decompose, compose, reorder or are
  Hangul jamo. All agree (`names::prep::tests::nfkc_agrees_with_the_unicode_3_2_0_oracle`, which reads the committed file).
- **NFKC against the official conformance file** `NormalizationTest-3.2.0.txt`: all lines, the invariant
  `c4 == NFKC(c1) == ... == NFKC(c5)`; passes. Run with `CERTPATH_NORMALIZATION_TEST=<path>`; without it the test returns at once.
- **Tables against Python's `stringprep`** (`in_table_a1`, `c3`, `c4`, `c5`, `c8`), every code point: no difference from the
  tables parsed from RFC 3454. B.2 is **not** comparable with `stringprep.map_table_b2`, which computes the fold with the
  running interpreter's `str.lower` (126 differences, all for characters such as Georgian capitals that have lower case only
  after Unicode 3.2). B.3 equals the C and F lines of `CaseFolding-3.2.0.txt` exactly (838 entries) and B.2 holds every B.3
  key plus 533 more, as RFC 3454 section 3.2 says (additional characters from the NFKC algorithm).
- **The lists of RFC 4518 2.2 against `ucd_3_2_0.category`**: the union of paragraphs 1 to 3 and U+200B covers every Cc and Cf code point
  of Unicode 3.2.0 (196) and nothing else of paragraph 3; the paragraph 4 list is exactly Zs, Zl and Zp (U+200B, which is Cf, is
  mapped to nothing, as the RFC says). The lists in `src/names/prep.rs` are the RFC's own, tested one by one in `rfc_4518_2_2_map`.

Where certpath differs from RFC 4518 as written: none known; a documented choice is that byte-identical encodings match before
preparation (`ROADMAP.md` D3). No third-party LDAP or X.509 peer was run (`AGENTS.md` invariant 10).
## OCSP responses (Git's OpenSSL 3.5.6 `ocsp`, 2026-12-05)

`tests/data/ocsp/gen_ocsp.sh` (run once in an empty scratch directory outside the repository, at about 06:30 UTC on
2026-12-05) built with `C:/Program Files/Git/usr/bin/openssl.exe`: an ECDSA P-256 CA (`ca`), a second one (`other`), an
RSA-2048 CA (`rsaca`), leaves with serials 0x1001 (good), 0x1002 (revoked, keyCompromise), 0x1003 (absent from the index:
unknown), 0x1004 (RSA), delegated responder certificates (`resp`: id-kp-OCSPSigning and ocsp-nocheck; `resp-nonocheck`;
`resp-badeku`: serverAuth only; `resp-noeku`; `resp-expired`: valid 2026-01-01 to 2026-02-01; `resp-other`: issued by
`other`), and 16 responses `r-*.der` by `openssl ocsp -index ... -rsigner ... -rmd sha256`, from requests `req-*.der`
(SHA-1 and SHA-256 CertID, with and without a nonce, one and two certificates). thisUpdate is the time of the run, so the
`.der` files are the fixtures; ECDSA is not deterministic. The keys were discarded; nothing is a secret. `oracle.txt` is
OpenSSL's own verdict and fields for each response (`ocsp -respin -CAfile -verify_other -resp_text`), `requests.txt` its
reading of each request, including the issuer name and key hashes certpath's tests use as the expected digests.

| Response | OpenSSL | certpath |
|---|---|---|
| `r-ca-good`, `r-del-good` (ByName), `r-del-good-bykey`, `-sha256`, `-nononce`, `-revoked`, `-unknown`, `-two`, `r-rsa-good`, `r-other-good` | `Response verify OK`, the status printed | accepted with the same status (`tests/ocsp.rs`, and with real hashes and signatures in `extras/certpath-tlskit/tests/ocsp.rs`) |
| `r-del-badeku`, `r-del-noeku` | `missing ocspsigning usage` | `ResponderNotAuthorized(NoOcspSigningUsage)` |
| `r-del-expired` | `certificate has expired` | `ResponderNotAuthorized(Validity)` |
| `r-del-othercaresp` | `unable to get local issuer certificate` | `ResponderNotAuthorized(NotIssuedByIssuer)` |
| `r-del-nonocheck` | `Response verify OK` (it would check the responder's revocation) | **differs**: refused (`RevocationUnchecked`) unless `accept_unchecked_responder` |
| `r-del-good-nonext` | verify OK, no Next Update | `Freshness(NoWindow)`, or accepted with a caller `max_age` |

Not run against a second implementation: there is no third-party peer (`AGENTS.md` invariant 10).

## Legacy string names (Git's OpenSSL 3.5.6, Python 3.14, 2026-12-05)

`tests/data/chains/legacy/gen_legacy.sh`, run once in an empty scratch directory outside the repository (about 02:30 UTC on
2026-12-05), built with `C:/Program Files/Git/usr/bin/openssl.exe`: `lg-t61-root` and `lg-bmp-root`, self-signed CAs whose
organizationName is the T61String or BMPString with the Latin-1 text of "Caf" E-acute " " U-diaeresis "n" i-diaeresis "code"
(`req -utf8` with `string_mask = MASK:0x6` and `MASK:0x802`: the table mask of the attribute is intersected with this one and
OpenSSL picks the first allowed type that holds the text), `lg-t61-leaf` and `lg-bmp-leaf`, leaves signed by them whose issuer
(`x509 -set_issuer`, whose argument is read as ISO 8859-1) names the same text as a UTF8String, and `lg-t61c-root`, the T61 root
in upper case. `oracle.txt` is OpenSSL's reading of the names with the types, `verify.txt` its verdicts.

| Case | OpenSSL | certpath |
|---|---|---|
| T61String root, UTF8String issuer of the same text (`t61-leaf`) | `verify`: OK (reads the T61String as ISO 8859-1) | refused by default (`Unsupported`); chains under `TeletexMapping::Latin1` |
| BMPString root, UTF8String issuer (`bmp-leaf`) | OK | chains, whatever the option |
| T61String root in upper case, UTF8String lower-case issuer | **error 20**, unable to get local issuer (ASCII-only folding) | **differs**: chains under `Latin1` (RFC 4518 folds the whole text, RFC 3454 B.2) |
| UniversalString | OpenSSL never emits one for a DirectoryString (the table masks exclude it); `asn1parse -genstr 'UNIVERSALSTRING:...'` confirms the layout, four octets per character, big-endian | covered by hand-built DER in the tests |

The two transcoders were compared once with Python's strict `utf-16-be` and `utf-32-be` codecs (`tools/transcode_oracle.py`,
`python -I`, standard library only; output `tests/data/transcode-oracle.tsv`, 4053 strings: boundary values, 2000 seeded random
strings of each type with surrogates, out-of-range values and odd lengths): the same text wherever Python decodes and the value holds
no surrogate cell, a refusal wherever Python refuses, and a refusal for every BMPString surrogate cell, including the valid UTF-16
pairs Python decodes, by the UCS-2 rule (`names::bmp_and_universal_transcoding_agrees_with_python_codecs`). The repository stays Rust only; the
tool is not run by any test.

## Git's OpenSSL 3.5.6: OCSP request encoding and responder (`extras/certpath-fetch`, 2026-12-05)

Two one-time checks of the request `certpath_fetch::ocsp::build_request` writes and of its transport. Nothing here is run by
the test suite except the first, which reads fixtures that were made once.

1. **Encoding, byte for byte.** `tests/data/ocsp/req-*.der` were written by `openssl ocsp -issuer ca.pem -cert leaf.pem
   [-sha256] [-no_nonce] -reqout` (`tests/data/ocsp/gen_ocsp.sh`; the nonce OpenSSL chose is in `requests.txt`). For seven of
   them (SHA-1 and SHA-256 `CertID`, with and without a nonce, an RSA issuer, another CA) `build_request`, given the same
   certificate, issuer key, hash and nonce, writes the identical octets: `hashAlgorithm` with NULL parameters, the version
   not encoded, no requestor, the nonce as `[2] EXPLICIT { { nonce, OCTET STRING { OCTET STRING } } }`
   (`certpath-fetch/ocsp_request::requests_are_byte_for_byte_what_openssl_builds`). The RFC 9654 2.1 example extension is a second,
   independent vector (`the_nonce_extension_is_the_example_of_rfc_9654_2_1`). The two-certificate request (`req-two.der`) is not
   written: RFC 9919 3.1.1 asks for one `Request`.
2. **A live responder.** A scratch directory outside the repository, an EC P-256 CA, two leaves (serial 0x1001 valid, 0x1002 revoked
   keyCompromise) and the database `index.txt` as in `gen_ocsp.sh`, then
   `openssl ocsp -port 18981 -index index.txt -CA ca.pem -rsigner ca.pem -rkey ca.key -rmd sha256 -nrequest 8 -ndays 7 -text`
   (this build takes only a port number after `-port`, so the responder listened on every interface for the seconds of the run;
   `-nrequest 8` ended it; keys discarded). The ignored test `certpath-fetch/openssl_responder::requests_encoded_here_are_answered_by_openssls_responder`
   (`CERTPATH_FETCH_OPENSSL_DIR`, `CERTPATH_FETCH_OPENSSL_URL`) sent, for each leaf, a `CertID` of SHA-1 and of SHA-256, each by `GET`
   and by `POST`, with a 32-octet nonce: 8 requests, and OpenSSL answered each (`-text` printed the decoded request, hash
   algorithm, name hash, key hash, serial and nonce, equal to ours). `certpath::ocsp::check_response` with tlskit's ECDSA P-256
   and SHA digests accepted all 8 as `successful`, signed by the issuer, nonce matched, status `good` for 0x1001 and `revoked`
   for 0x1002. The `GET` targets OpenSSL logged are `/` and the percent-encoded standard base64 (`%2F`, `%3D`, `%2B`), which it
   decoded: the RFC 9919 6 form, not base64url. It answers a `POST` sent to `/`.

The CRL side of the loopback tests uses the fixtures of the section "Git's OpenSSL 3.5.6: revocation fixtures" (`tests/data/chains/crl`:
`openssl ca -gencrl` output, verified once with `openssl verify -crl_check_all`, verdicts in `oracle.txt`); `fetch_and_check`
gives the same verdicts for the leaves of that chain with the CRLs fetched over HTTP from the distribution point in the leaf
(`certpath-fetch/fetch_check::the_openssl_chain_gets_the_oracles_verdicts_from_crls_fetched_from_its_distribution_points`).
No third-party HTTP peer was used: the HTTP client is checked against its own loopback servers and, for OCSP, against OpenSSL's
responder, whose HTTP is its own (`AGENTS.md` invariant 10).

## Git's OpenSSL 3.5.6: the certs-only messages and the decoy (2026-12-05)

`tests/data/caissuers/gen.sh` records how the fixtures of the caIssuers work were made, once, in a scratch directory outside
the repository, with `openssl crl2pkcs7 -nocrl -certfile ... -outform DER` (the degenerate `SignedData` of RFC 5652 5.2
paragraph 8): `root-int-leaf.p7c` (the three certificates of `tests/data/chains`), `int.p7c` (the intermediate of
`chains/crl`) and `root-int-with-crl.p7c` (two certificates and a CRL in the `crls [1]` field). `openssl pkcs7 -inform DER
-print_certs` read them as three, one and three PEM blocks (the CRL is the third of the last); `certpath_fetch::cms` reads the same
certificates, byte for byte equal to the DER fixtures they were made from
(`certpath-fetch/cms::openssls_certs_only_messages_read_as_openssl_reads_them`). `decoy-int-ca.der` is a self-signed CA
certificate with the subject and the `subjectKeyIdentifier` of `chains/int-ca.der` and another P-256 key (discarded), for the
backtracking tests (`certpath-cli/cli::a_certificate_of_the_issuers_name_that_leads_nowhere_is_backed_out_of`). OpenSSL
has no path builder with backtracking that was run as a peer here: `openssl verify` was not asked about the decoy, and no
interoperability is claimed (`AGENTS.md` invariant 10). The indirect CRLs of `certpath-fetch/indirect_crl` are not OpenSSL's:
`openssl ca -gencrl` cannot write the `certificateIssuer` entry extension (`docs/notes/fetch.md`, "Indirect CRLs").

## Post-quantum and CNSA fixtures (`tests/data/pq`, 2026-12-06)

OpenSSL 3.5.6 again; every key is a throwaway and not kept. Roots are self-signed with `basicConstraints critical,CA:TRUE`, `keyUsage
critical,keyCertSign,cRLSign` and a subject key identifier (the CNSA 2.0 self-signed CA of the draft's section 7.1); leaves are `x509 -req` or
`x509 -new -force_pubkey` signed by the root.

| Fixture | Made with |
|---|---|
| `mldsa87_root`, `mldsa87_leaf`, `mlkem1024_leaf`, `mldsa87_leaf_noeku`, `mldsa87_leaf_noski` (no key identifier), `mldsa87_crl` | ML-DSA-87 root; leaves with `keyUsage critical,digitalSignature` (or `keyEncipherment` for the ML-KEM-1024 key) and `extendedKeyUsage serverAuth` (none for `_noeku`), SKI and AKI; `openssl ca -gencrl` |
| `mldsa65_root`, `mldsa65_leaf`, `mldsa65_crl` | the same with ML-DSA-65 |
| `p384_root`, `p384_leaf`, `p384_leaf_sha256`, `p384_leaf_sha512`, `p384_crl_sha384`, `p384_crl_sha256` | P-384 root signed with SHA-384; leaf with `-sha384` and `-sha256`; CRLs with `-md sha384` and `-md sha256` |
| `p256_root`, `p256_leaf` | P-256, SHA-256 |
| `rsa3072_root`, `rsa3072_leaf`, `rsa3072_leaf_sha256`, `rsa2048_leaf`, `rsa3072_crl_sha384`, `rsa3072_crl_sha256` | 3072 bit RSA root with SHA-384; a 3072 bit leaf with SHA-384 and SHA-256, a 2048 bit leaf with SHA-384; CRLs with each hash |
| `slhdsa_sha2-128s` | a copy of x509kit's `tests/data/pq` fixture |
| `rfc9802_appendix_a_hss` | the certificate printed in RFC 9802 Appendix A (DER from the PEM), not OpenSSL |

The dates are 2026-12-06 to 2126; the tests validate at 2027-01-01 (the HSS certificate at 2027-01-15, inside its 2024 to 2034 validity).
