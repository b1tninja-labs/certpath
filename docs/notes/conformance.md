# Conformance sources

None of these is in the repository. Facts below were checked on 2026-12-04 unless noted.

## NIST PKITS

- NIST CSRC project page "PKI Testing" lists the "X.509 Path Validation Test Suite" (search result titles show version
  1.07 on one page and 1.0.1 posted 2011-04-14 in the text). Description (search snippet, not the page): developed by
  NIST with BAE Systems and NSA, written against X.509 and RFC 3280; vectors and test material are public domain (a US
  Government work). A separate path discovery suite exists for modules that already pass PKITS.
- `pkix` already holds a record (its `docs/rfc-map.md`, copied here without re-fetching): PKITS 1.0.1,
  `PKITS_data.zip` 3,052,513 octets, sha256 `592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665`;
  `PKITS.pdf` 5,027,216 octets, sha256 `506913f4b727704ee1b52b17aa472dc6fbcf01e41e7ad88ba505f29c1a74d9ea`; 247 cases,
  all passing in `pkix` on 2026-11-13. Cases that need revocation data use CRLs; certpath takes revocation as data, so the
  harness answers from the CRL contents (row `conformance::pkits_revocation_cases_via_caller_status`).
- `nist_search` errored ("index has schema version 1; this primarysource reads version 2"), so no PKITS section was read
  through the tools, and PKITS.pdf is not under `D:/reference/nist/corpus`. **Wired 2026-12-04 (`tests/support/pkits.rs`,
  `tests/data/pkits_cases.tsv`):** the data zip is in pkix's cache (`%LOCALAPPDATA%\pkix\pkits\PKITS_data.zip`, sha256
  as above, verified), extracted outside the tree to a directory named by `CERTPATH_PKITS_DIR`; the case table is pkix's
  record of PKITS.pdf (`D:/code/pkix/tests/pkits_cases.py`), a second-hand reading. Sections run: 4.1 (signatures), 4.2
  (validity), 4.3 (name chaining), 4.5 (self-issued), 4.6 (basic constraints and path length), 4.7 (key usage), 4.16
  (private extensions): 57 cases, of which DSA (4.1.4 to 4.1.6) and five of 4.5 (path unverified) are not run, and
  3 (4.5.2, 4.7.4, 4.7.5) are expected valid here though PKITS says invalid, because their invalidity is CRL-driven (found
  empirically: the harness expects acceptance and fails if that changes). Result: 47 cases pass with an accept-all
  verifier in the core crate (4.1.2 to 4.1.6, which depend on signatures, and the five unverified 4.5 cases are not run), 49 with real signatures in
  `extras/certpath-tlskit` (RSA 1024, SHA-1, through the adapter's legacy switch). Sections 4.4 and 4.14 and 4.15
  (CRLs) are not run by this row: revocation data is not parsed here. 4.8 to 4.12 (policy) are run by the policy bullet below. Section 4.13 (name
  constraints, 38 cases, `tests/data/pkits_nc_cases.tsv`) runs in `nameconstraints::pkits_4_13_name_constraints` (a separate list so the
  47-case count above stays put) and all 38 agree with PKITS under an accept-all verifier (2026-12-04, corpus from `pkix`'s cache). The row `conformance::pkits_non_revocation_cases` is `[ok]` for that
  subset; without the corpus the test prints that it skipped and passes, which is why `CERTPATH_PKITS_REQUIRED=1` exists.
- **PKITS 4.8 to 4.12, policy (M7, 2026-12-04):** `tests/data/pkits_policy_cases.tsv` holds the 86 cases of those sections
  with the expected result, the certificate stems, the indicators (`explicit`, `mapping_inhibit`, `inhibit_any`) and the
  initial-policy-set of each, converted by a script (kept outside the repository) from pkix's `pkits_cases.py`, which
  records PKITS.pdf version 1.0.1 as read by pkix on 2026-11-13. **PKITS.pdf was not read here: the table is second-hand,
  as for the other sections.** Run with the data zip extracted from pkix's cache (sha256 as above, verified) and an
  accept-all verifier: all 86 meet the recorded expectation (44 valid, 42 invalid; the rejections are `PolicyRequired` at
  position 0 (1 case), 1 (11), 2 (9), 3 (11) and 4 (8) and `PolicyMappingAnyPolicy` (2)). No case is skipped and none is
  known to differ. Not run: these sections with real signatures (the extras package was not extended) and the CRL part
  of the cases (every case runs with `AssumeNotRevoked`; none of the 42 rejections is CRL-driven, since each is a policy
  failure). Test: `policy::pkits_policy_sections_4_8_to_4_12`, which prints a skip without `CERTPATH_PKITS_DIR`.
- PKITS predates RFC 9549 and RFC 9618. An expected result that depends on a name or policy rule changed since must be
  checked against the amended text.

## x509-limbo

Source: github.com/C2SP/x509-limbo (Apache-2.0), cloned with `git clone --depth 1` on 2026-12-04 into an empty directory
outside this repository (`D:\temp\claude\wt3\limbo_src`), the content treated as data and read with `python -I`.
Pinned: commit `b12423782a88abead01141fa6582254e3eb49e74` (committed 2026-11-17T10:57:29-05:00);
`limbo.json` 42,090,890 octets, sha256 `c9a78461068eadea677a354d096688bf9b7cee2647ee52193f33538eed161d30`;
`limbo-schema.json` sha256 `996862fad1209718c5c7957c2f3529aa6036de98923e4782d3b8885f75897af5`; `LICENSE` sha256
`e8de1a7393457e9c88768b78e6ba790622fbefb040ce48194c2cb0f1b6d4e9ff` (copied unchanged to
`tests/data/LICENSE-x509-limbo-apache-2.0`). Modification notice (Apache-2.0 section 4): the JSON was reduced to
tab-separated text, the PEM certificates were turned into base64 DER and deduplicated, and testcases were left out
(below); no value was changed.

The schema was read first. A testcase has `id`, `features`, `validation_kind` (`SERVER` or `CLIENT`), `trusted_certs`,
`untrusted_intermediates`, `peer_certificate`, `validation_time` (or null), `key_usage`, `extended_key_usage`,
`expected_result` (`SUCCESS` or `FAILURE`), `expected_peer_name` (server validation) or `expected_peer_names`, an
optional `max_chain_depth` and `crls`. limbo hands a validator an unordered pool, not a path. The corpus holds 9,807
testcases: 9,572 BetterTLS (9,491 name constraints, 81 path building), 109 `rfc5280`, 56 `webpki`, 22 `crl`, 14
`online`, 13 `pathlen`, 11 `pathological`, 6 `rfc9881` (ML-DSA), 3 `cve`, 1 `invalid`.

**Conversion** (`tools/limbo_extract.py`, sha256 `252d29db986a6ea6f335ff1920527affa0d8b67074bcebaee945c734c8ffb77d`;
`python -I tools/limbo_extract.py limbo.json OUTDIR --sample 25 12`): `limbo_certs.tsv` holds each distinct certificate
once (id = first 16 hex of its SHA-256, base64 DER), `limbo_cases.tsv` one testcase per line (id, kind, expected, time,
expected peer name, features, EKU OIDs, key usage, `max_chain_depth`, trusted, untrusted, peer). **Skipped, with counts
over the whole corpus:** 22 CRL testcases (revocation data is not part of this extract), 6 ML-DSA, and 69 in all of
these plus 16 `webpki::san`, 9 `webpki::cn`, 5 `webpki::aki`, 4 `pedantic-webpki-eku`, 4 `pedantic-webpki-subscriber-key`
and 3 `pedantic-public-suffix-wildcard` testcases, which test host name matching or the CA/Browser Forum profile, not
section 6. That leaves **9,738 testcases in scope**. The committed extract is **677** of them: every in-scope testcase
except BetterTLS name constraint cases (those are sampled: the cases `tcN` with `N` a multiple of 25 where limbo expects
failure and a multiple of 12 where it expects success, 430 of 9,491, because the whole corpus is 24 MB of base64) and
including all 81 BetterTLS path building cases. The extract is 2.6 MB. `CERTPATH_LIMBO_DIR` points the tests at an extract
made without `--sample` (`python -I tools/limbo_extract.py limbo.json OUTDIR`); the whole of the 9,738 gives the same
divergences, in both runs, as the committed 677, so the recorded set is exact for the corpus.

**Harness** (`tests/support/limbo.rs`, shared by the core crate and `extras/certpath-tlskit`): certpath builds no
paths, so the harness does what a caller does. From the peer it follows issuer name to subject name
(`certpath::names::dn_matches`) through the untrusted pool to a trusted certificate (depth first, at most 64 chains and
20,000 graph nodes per testcase, a certificate never twice), tries each chain with `validate` and answers accepted when
one validates; otherwise the answer is the first error. Mappings: a missing `validation_time` is 2026-12-04T00:00:00Z
(this crate reads no clock; limbo's own harnesses use the clock) and a fractional one is cut to the second;
`max_chain_depth` counts logical intermediates, so a self-issued one is free (the harness skips chains with more, since
`Inputs::max_path_len` counts every certificate); the first `extended_key_usage` becomes `Purpose::extended_key_usage`;
`key_usage` is not mapped (2 testcases, `webpki::cryptographydotio-chain` and its missing-intermediate variant; both agree with limbo). The expected peer name (`DNS` or `IP`) is checked
with `certpath::hostname::verify` (RFC 9525 section 6, wildcards on, the text of an IP address turned into octets by the
harness; `tests/support/limbo.rs::name_check`), and the answer says so when that is what refused (`Hostname/<error>`). Of the
493 committed testcases that limbo expects to fail, certpath refuses 304 at a step of 6.1, finds no path for 14 and 119 are
refused by `hostname::verify` alone; over the whole corpus 5,939, 14 and 2,807 of 8,816.

**Result.** Every answer that differs from limbo's expectation is a row of `tests/data/limbo_divergences.tsv` (id,
expected, the answer with the accept-all verifier of the core crate, the answer with real signatures through the
adapter, class), and `conformance::limbo_cases_in_scope` and `extras/certpath-tlskit/tests/limbo.rs` require the set and
each answer to match exactly. The committed 677 give 58 divergences with the accept-all verifier and 48 with real
signatures (the same 48 plus 10 in which a bad signature or an unsupported key is only caught by a real verifier). All
48 are classified; **none was resolved by changing the validator** except the two named after the table, and every one is a row where certpath is more
permissive than limbo (44 `F` accepted) or refuses a form it does not process (4 `S` rejected). Counts by class:

| Class | n | What limbo expects, and why certpath answers otherwise |
|---|---|---|
| `ANCHOR-CONSTRAINTS` | 15 | A name constraint carried by the trust anchor certificate (the root in `rfc5280::nc`, `pathological::nc-dos-1` and `-2`). certpath uses the anchor's name and key only; RFC 6818 4 (read) says that the algorithm of 6.1 has no processing rules for further information in such a certificate and that an implementation is free to use it or ignore it. A caller who wants them maps them into the inputs; that row (`anchor::anchor_certificate_extensions_are_inputs_only_when_mapped`) and the initial-subtree inputs are still open. |
| `ANCHOR-OWN` | 11 | A defect of the anchor certificate itself (expired, no or non-critical `basicConstraints`, `keyCertSign` unset, an unknown critical extension, a critical or missing SKI or AKI, a 1024-bit key). Same reason: the anchor is not a path member, so its validity and extensions are not examined. |
| `PROFILE` | 12 | A section 4 profile or CA/Browser Forum rule that 6.1 does not check: AKI or SKI missing, serial zero or over 20 octets, a SAN that is not critical with an empty subject, a non-critical `policyConstraints`, `nameConstraints` in an end entity, `cA` true with `keyCertSign` unset in a leaf, a CA in leaf position. `PLAN.md` leaves profile lints out (RFC 5280 6.1 paragraph 3). |
| `EKU-CHAIN` | 6 | An intermediate whose `extKeyUsage` lacks the leaf's purpose (BetterTLS `pathbuilding`). RFC 5280 4.2.1.12 (read) states a purpose for the certificate that carries it and defines no chaining; `Inputs::purpose` applies to the target only. |
| `EMAIL-MAILBOX` | 4 | A name constraint that names a particular mailbox (`foo@example.com`, `*@example.com`, ...) is expected to permit it. certpath refuses it as `NameConstraintUnsupported`: RFC 9549 2.2 removed that form and RFC 9598 6 deprecates it (both found by search, the section text of RFC 9549 2.2 read earlier, `docs/notes/nameconstraints.md`). A fail-closed refusal, not an acceptance. |
| `WILDCARD-NC` | 2 | A `*.example.com` SAN against an excluded `bar.example.com` (`cve-2025-61727`). RFC 5280 gives no wildcard semantics to a dNSName in a SAN; certpath compares the name as written, so the wildcard is not inside the excluded subtree. The expectation rests on RFC 9525 matching, which is not built. |
| `ACCEPT-ALL` | 10 | Core run only: a bad signature or an unsupported key or curve (DSA root, P-192 root, explicit curve) that the accept-all verifier cannot see; the real run agrees with limbo. |

The 4 `S` divergences are the `EMAIL-MAILBOX` ones; the other 44 real divergences are `F` testcases that certpath accepts.
**Resolved by the IDNA2008 work (2026-12-05), not by changing a rule to fit a case:** `webpki::cn::punycode-not-in-san` (`xn--n3h.com`) and
`webpki::cn::utf8-vs-punycode-mismatch` (`xn--test--wg5h0h.com`) were two of the nine `CN-PROFILE` rows; the peer name of each is an
`xn--` label that is no valid A-label under IDNA2008 (RFC 5891 5.4, `docs/notes/idna.md`: the first decodes to U+2603, which is DISALLOWED), so
`hostname::verify` now refuses the reference identifier (`Error::InvalidReference`) and the answer agrees with limbo's expectation. The
agreement comes from the A-label check, not from the CN profile rule, which certpath still does not apply.
**Resolved by the host name work (2026-12-04), not by changing a rule to fit a case:** `MAILBOX-SYNTAX` (`rfc5280::nc::nc-permits-invalid-email-san`,
`invalid@address@example.com` under a permitted `example.com`) agrees now that an `rfc822Name` must be a `Mailbox` of RFC 5321
4.1.2 (`ROADMAP.md` M6, `nameconstraints::rfc822_name_must_be_a_syntactically_valid_mailbox`; the answer is `NameMalformed` at
the leaf), and `rfc5280::san::underscore-dns` (class `PROFILE`) agrees because `hostname::verify` refuses an expected peer name
with an underscore as an invalid reference identifier (`Hostname/InvalidReference(0)`: the preferred name syntax choice of
`docs/notes/hostname.md`; RFC 9525 was not re-read for that, the rule is the crate's documented choice).
No third-party peer is involved: limbo's expectations
are those of its authors and of the validators its harnesses ran, not a second implementation tested here.

Not run: the CRL testcases (certpath's `CrlChecker` takes caller-supplied CRLs; this extract has none) and the
`rfc9881` ML-DSA ones (no verifier).

### x509-limbo, host name testcases (2026-12-04)

`limbo.json` was downloaded again from `raw.githubusercontent.com/C2SP/x509-limbo/b12423782a88abead01141fa6582254e3eb49e74/limbo.json`
into an empty directory outside the repository (untrusted data, read with `python -I`): 41,805,636 octets with LF line endings,
sha256 `56799cefd65fc9e0bdb9cb0f97fce6734533b45df3de4fc17fdc7b7b79654fca`; with each LF turned into CRLF (which is how the first
clone on Windows held it) it is the 42,090,890 octets and the sha256 `c9a78461...d161d30` recorded above, so the content is the pinned one.
`tools/limbo_extract.py` (now sha256 `62ddbe4abdda7a01be4f80f0ffbfae8425059b3200440981d401573c48fb6660` over its LF form) writes, besides the
unchanged `limbo_cases.tsv`, `limbo_hostname_cases.tsv`: the `SERVER` testcases `webpki::san::*` and `webpki::cn::*` whose expected peer name is `DNS` or
`IP`, 25 of them (16 and 9). Skipped with a count: 3 `pedantic-public-suffix-wildcard` testcases (`hostname` claims no public suffix list,
`docs/notes/hostname.md` "Not done"). The 10 `CLIENT` testcases with an `RFC822` expected name are not host name checks and `hostname` has no
rfc822 reference; they stay in the path extract with no name check. `limbo_certs.tsv` grew by 50 certificates.

Each case runs through `validate` and then `hostname::verify` with `Options { wildcards: true }` (limbo's `expected_peer_name` is a Web PKI
server name). All 25 plus every testcase of the path extract with an expected name (687 in all; 402 match their SAN, 285 are refused by the
name alone) go through it, and a testcase limbo expects to succeed must match. Divergences, all `F` accepted in both runs:

| Class | n | What limbo expects, and why certpath answers otherwise |
|---|---|---|
| `CN-PROFILE` | 7 | The seven `webpki::cn` testcases (of nine; see below for the other two): the Subject CN is malformed or is not a character-for-character copy of a SAN entry (CA/Browser Forum BR 7.1.4.3), while the SAN holds the expected name. RFC 9525 section 2 paragraphs 9 and 10 (read, `docs/notes/hostname.md`) say the CN identifies nothing, so certpath never reads it; the rule is a profile rule, not a name match. |
| `PROFILE` | 1 | `webpki::san::san-critical-with-nonempty-subject`: a critical `subjectAltName` with a non-empty subject (the same BR profile rule as `rfc5280::san::noncritical-with-empty-subject`). |

The other 15 agree: wildcard in the left-most label, embedded and non-left-most wildcards, a wildcard across labels, an emoji and a U-label
as presented names (refused), IP and DNS mismatches, a missing SAN and a bare `*` or `*` over a TLD. The full corpus (9,763 testcases, `CERTPATH_LIMBO_DIR` pointing at an extract made
without `--sample`) gave the same 60 and 10 divergences when it was run (2026-12-04; not re-run after the IDNA2008 work, which removes the two rows named above from both counts). Mutants: `docs/notes/mutations-conformance.md`.

## Wycheproof

C2SP Wycheproof has no X.509 path vectors (per `tlskit`'s survey, not re-verified here). It applies to the verifier adapter
only. `extras/certpath-tlskit/tests/wycheproof.rs` reads `tlskit`'s transcription in place
(`../../../tlskit/tests/data/wycheproof/*.txt`: tab-separated, Apache-2.0, Wycheproof commit
`c0cfeee0654850a5f407628a00381e6e685227cd`, provenance in that directory's `README.md` and `MANIFEST.tsv`; nothing is
copied here) and turns each vector into the `SignatureRequest` a path validation would pass: an RSA or EC
`SubjectPublicKeyInfo` built from the group's key (`x509kit::oids` constants), the X.509 algorithm identifier, the
message as the signed octets and the signature value.

| File (tlskit transcription) | Algorithm identifier | valid | invalid | acceptable | Result through the adapter |
|---|---|---|---|---|---|
| `rsa_signature_2048_sha256` | `sha256WithRSAEncryption` | 9 | 249 | 1 | all valid accepted, all invalid `Rejected`, the acceptable one (`MissingNull`) rejected |
| `rsa_signature_3072_sha384` | `sha384WithRSAEncryption` | 7 | 135 | 1 | same |
| `rsa_signature_4096_sha512` | `sha512WithRSAEncryption` | 7 | 96 | 1 | same |
| `ecdsa_secp256r1_sha256` (DER) | `ecdsa-with-SHA256` | 132 | 176 | 0 | same |
| `ecdsa_secp384r1_sha384` (DER) | `ecdsa-with-SHA384` | 155 | 176 | 0 | same |
| `ecdsa_secp256r1_sha512` (DER) | `ecdsa-with-SHA512` | | | | all 268 `Unsupported`, never accepted |
| `ecdsa_secp384r1_sha256` (DER) | `ecdsa-with-SHA256` on a P-384 key | | | | all 190 `Unsupported`, never accepted |
| `rsa_pss_2048_sha256_mgf1_32` | `id-RSASSA-PSS` (parameters not read) | | | | all 81 `Unsupported`, never accepted |

The `acceptable` cases carry no required answer (Wycheproof's flag marks an encoding the specification neither requires
nor forbids); the test records that the adapter does not accept them, not that it must. Not run: the P1363 ECDSA files
(an X.509 `ecdsa-with-*` signature is DER), the other PSS files (the adapter does not read `RSASSA-PSS-params`), the
RSA-encryption, AEAD, MAC, KDF and key agreement files (not signatures). The row is `[ok]` (2026-12-04) with its tests
named in the adapter package, `certpath-tlskit/wycheproof::...` (the core crate has no verifier; `tests/roadmap_rows.rs`
reads that form from `extras/certpath-tlskit/tests`). A mapping mutant that swaps a hash or a curve, maps RSASSA-PSS or
`ecdsa-with-SHA512`, or answers a refusal as a rejection fails them; the one that removes the SHA-1 gate does not (no SHA-1
vector is in these files) and is caught by `certpath-tlskit/adapter::tlskit_adapter_maps_x509_algorithms`
(`docs/notes/mutations-adapter.md`).

## The 40 real CA certificates and the OpenSSL chains

x509kit's `tests/data/real` (40 certificates, read in place, not copied): `extras/certpath-tlskit/tests/real.rs` validates
each as a one-certificate path anchored on itself, at its own notBefore, against `openssl verify` captured once
(`extras/certpath-tlskit/tests/data/real_roots_oracle.txt`). The chains under `tests/data/chains` are generated with Git's
OpenSSL (`docs/notes/oracles.md`).

## RFC 5280 appendix C

C.1 (RSA self-signed certificate, 578 octets, serial 17, cn=Example CA,dc=example,dc=com, valid 2004-04-30 14:25:34 to
2005-04-30 14:25:34 GMT, 1024-bit key, `subjectKeyIdentifier`, `keyUsage` keyCertSign and cRLSign, critical
`basicConstraints` cA) and C.2 (629 octets, serial 18, cn=End Entity, valid 2004-09-15 11:48:21 to 2005-03-15 11:48:21
GMT, an rfc822Name SAN, `authorityKeyIdentifier`, `keyUsage` digitalSignature and nonRepudiation) form, with the CRL of
C.4, "a minimal certification path" (appendix C paragraph 1). Both are signed with `sha1WithRSAEncryption`.

Read through primarysource on 2026-12-04 (`rfc_read` RFC5280 section C, C.1, C.2). **The RFC text of this edition holds
annotated `dumpasn1` listings (offset, length, value), not hex.** `tools/rfc5280_appendix_c.py` (sha256
`b16010e3d479be627fe76843ee4b48594aeba7bb6d17ff0349917b8bd896c2ee`) rebuilds the DER from the listing's values by a small
writer, asserts the lengths and the offsets of the main elements the listing prints (certificate 578 and 629 octets;
`tbsCertificate` at 4, subject public key at 201, extensions at 363, signature algorithm at 431 and 482, signature at
446 and 497, the extension starts), and verifies both RSA signatures (PKCS#1 v1.5, SHA-1) over the rebuilt
`tbsCertificate` with the C.1 key in pure Python, so a mistake in transcribing a modulus, a date or a name could not
survive. The result is `tests/data/rfc5280/c1.der` (sha256 `8cbea8df6e0321e8547bb59b8c0523fa36fc30ce40ed2a0e76c5ec19aad56136`)
and `c2.der` (sha256 `db6380d23276ffac1287835039590ed11ada908f884d4e65477ae8f9f73dfb5a`). C.3 (DSA) and C.4 (the CRL) are
not converted.

Result: the path (C.2 under the C.1 anchor) validates with the accept-all verifier and with a pinned stand-in for the RSA
check (`conformance::rfc5280_appendix_c_minimal_path_validates`), at 2005-01-01, and fails at the second outside either
validity. **With real signatures** (`extras/certpath-tlskit/tests/appendix_c.rs`) it validates when
`TlskitVerifier::allow_legacy` is set (RSA 1024 with SHA-1 through `tlskit::sigverify`); with the default strict adapter
the same path is refused `SignatureUnsupported` at step Signature, position 0, distinct from `SignatureRejected`, and the
adapter names no scheme for the SHA-1 identifier unless the switch is on. A corruption in the signature or in the
signed octets is `SignatureRejected` under the legacy switch.

## Corpus terms

D10 in `ROADMAP.md`.

## PKITS revocation cases (sections 4.4, 4.14, 4.15)

`tests/data/pkits_crl_cases.tsv` holds 66 cases (21 of 4.4, 35 of 4.14, 10 of 4.15) with the certificate stems and the CRL
stems, extracted by a throwaway script (outside the tree) from pkix's `tests/pkits_cases.py`. **Second-hand, like
`pkits_cases.tsv`:** PKITS.pdf was not read here, so the expected results (and which listed certificates are path
members) are pkix's record, not a reading of the document. The pkix record lists the certificates of CRL issuers
(`indirectCRL CA1`, `... cRLIssuer`, `Separate ... CRL Signing Cert`) among the path; the harness
(`tests/support/pkits.rs::run_crl_case`) takes the path to be the chain from the target back by issuer and subject names and
hands every other listed certificate to `CrlChecker` as a CRL issuer (with the path from the anchor to it). The data is the
same corpus as `pkits_cases.tsv` (`CERTPATH_PKITS_DIR`; public domain per the CSRC page, D10); nothing from it is committed
except the case table.

`conformance::pkits_revocation_cases_via_caller_status` runs all 66 with an accept-everything verifier (the case that
needed signatures, 4.4.4, is a CRL whose signature BIT STRING has an unused bit, refused structurally);
`extras/certpath-tlskit/tests/pkits_revocation.rs` runs the same 66 with real RSA signatures through `tlskit`. Both pass:
all 66 match the recorded result. 4.4.21 (CRL signing certificate revoked by the root's CRL) needs the nested check of
the CRL issuer's path. The PKITS cases of sections 4.5 and 4.7 that involve CRLs (self-issued CRL signing keys, key usage
of the CRL issuer) are not run: their recorded paths are the open question of `PATH_UNVERIFIED` (D13).

