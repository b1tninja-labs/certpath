# OCSP: reading, authorising and verifying a response

Written 2026-12-05. `src/ocsp.rs` turns the octets of an RFC 6960 `OCSPResponse` into the `OcspRecord` that
`CrlChecker::with_ocsp` consumes (`docs/notes/revocation.md`). Certpath fetches nothing and sends no request: the caller
has the response, knows which certificate and issuer it asked about, and says whether it sent a nonce.

## Status of the documents (rfc_info, 2026-12-05)

- RFC 6960 is current (PROPOSED STANDARD), obsoletes RFC 2560 and RFC 6277, **updated by RFC 8954 and RFC 9654**. 6 errata
  verified; two matter here (eid 6166 and 6167, and the note 6165): `KeyHash` is the SHA-1 of the `subjectPublicKey` BIT
  STRING **value without the unused-bits octet**, as RFC 6960 4.1.1 says for `CertID.issuerKeyHash`.
- RFC 9654 (current) obsoletes RFC 8954 and updates RFC 6960 4.4.1: a nonce is 1 to 128 octets (2.1).
- RFC 5019 is **obsolete**, obsoleted by RFC 9919 (current, 2026-07). The lightweight profile is read from RFC 9919.

## Shape

`check_response(response, &Expected, &dyn SignatureVerifier, &dyn DigestProvider) -> Result<Verified, Error>`.

- `Expected`: the certificate DER, the `Issuer` (name and working key; from a certificate, an anchor, or parts), the
  validation time, the `Nonce` policy, an optional `max_age`, `accept_unchecked_responder`, and the x509kit read policy.
- The signature goes through the existing `SignatureVerifier` (`sig.rs`): the signed octets are the exact DER of
  `tbsResponseData` as received. The digests (CertID, byKey) go through a new small trait `DigestProvider`, because
  certpath carries no hash (AGENTS.md invariant 1). `extras/certpath-tlskit` implements it over tlskit's SHA-1 and SHA-2
  (`TlskitDigests`).
- `Verified` holds the record (current at `time` by construction), `producedAt`, who signed (`Signer::Issuer` or
  `Delegated`) and whether the nonce matched.

## What is checked, in order, and where it comes from

| Step | Rule | Source |
|---|---|---|
| status | an error status is `Error::Status` and carries no bytes; `successful` needs `responseBytes`; 4 and values above 6 are malformed | RFC 6960 4.2.1 (lines 748-800) |
| type | `responseType` must be `id-pkix-ocsp-basic`, else `UnsupportedResponseType` | 4.2.1 |
| encoding | exactly DER (berkit DER mode, no trailing octets), at every level | 4.2.1 "SHALL be the DER encoding" |
| structure | `BasicOCSPResponse`, `ResponseData`, `SingleResponse`, `CertID`, `CertStatus`, `RevokedInfo`, `Extensions` as in B.2; `version` DEFAULT v1 is not encoded (X.690 11.5) and a version other than v1 is `UnsupportedVersion`; `CRLReason` checked by x509kit | 4.2.1, 4.2.2.3 paragraph 2, B.2 |
| issuer | the certificate's issuer name must match the caller's issuer (RFC 5280 7.1 match, `names`) | 3.2 item 1 |
| signer | the `ResponderID` (byName: name match; byKey: SHA-1 of the key bits **without** the unused-bits octet) must name the issuer, or a certificate in `certs` | 4.2.2.3 paragraph 9; errata 6166, 6167 |
| delegation | a `certs` entry other than the issuer must: carry only extensions certpath processes (`critical::check`); be issued by the issuer's name and **signed by the issuer's key**; the certificate being checked must be signed by that same key; be valid at the validation time; have `id-kp-OCSPSigning` in `extKeyUsage` (`anyExtendedKeyUsage` is not it); carry `id-pkix-ocsp-nocheck` with a NULL value, unless the caller waives that | 2.2 paragraph 5, 2.6, 4.2.2.2 paragraphs 4, 5, 8-11, 4.2.2.2.1 |
| signature | verifier asked with the signer's working key, the response's `signatureAlgorithm`, the `tbsResponseData` octets and the BIT STRING (whole octets only); `id-alg-unsigned` is refused before asking | 4.2.1 paragraph 11 |
| nonce | `Nonce::NotSent` ignores any nonce (RFC 9919 5 paragraph 4); `Prefer(n)` refuses a different nonce and falls back to the time check when there is none (RFC 9919 5 paragraph 3); `Require(n)` also refuses absence. The extension value is the DER `OCTET STRING` of 1 to 128 octets (RFC 9654 2.1 and its example) | RFC 9654 2.1; RFC 9919 5 |
| extensions | an unrecognised critical extension in `responseExtensions` or in the used `singleExtensions` is refused. Understood: the nonce and `id-pkix-ocsp-extended-revoke` (value NULL). A critical CRL reference or archive cutoff is a defined extension certpath does not process, so it is refused too | 4.1.2 paragraph 2 (unrecognised critical), 4.4 |
| CertID | the `SingleResponse` whose `CertID` has the certificate's serial, and whose `issuerNameHash` is the hash (the CertID's own algorithm) of the DER of the certificate's `issuer` field and `issuerKeyHash` the hash of the issuer's key bits. Several matches must agree exactly (RFC 9919 3.2.1: SHA-1 and SHA-256 twins) or `ConflictingResponses` | 4.1.1 paragraphs 19-22; RFC 9919 3.2.1 |
| window | `thisUpdate <= time <= nextUpdate`; with no `nextUpdate` the caller's `max_age` decides (`time - thisUpdate <= max_age`), none means refusal (RFC 9919 5 paragraph 5 would refuse any response without it) | 3.2 items 5, 6; 4.2.2.1 |

## Decisions where the text leaves room (all fail closed)

- **Hashes**: an unknown hash algorithm, MD2 and MD5 have no output length in x509kit, so a `CertID` that names one matches
  nothing. If the provider cannot hash, the result is `DigestUnsupported`, never a match.
- **`producedAt`** is parsed and returned, not compared to the time. RFC 6960 3.2 lists `thisUpdate` and `nextUpdate` only.
- **Responder revocation** (4.2.2.2.1): certpath cannot check a responder certificate's status. Without `ocsp-nocheck` the
  response is refused (`RevocationUnchecked`) unless the caller sets `accept_unchecked_responder` (the third option,
  local policy). The nocheck value must be the NULL; `skips_status_check` is the same rule used for path certificates.
- **Local trusted responders** (4.2.2.2 criterion 1, "a local configuration of OCSP signing authority") are not built:
  a response signed by a key that is neither the issuer's nor a delegation issued by the issuer is refused. Not built, by
  scope; a caller with a pinned responder can pass its certificate as the issuer.
- **The responder certificate is not path-validated** beyond direct issuance by the issuer: name constraints and policies
  of the issuer's own path are not applied to it (RFC 6960 makes the delegation direct).
- **Version**: a DER encoder omits `v1`; an encoded `v1` is refused as a default encoded. A response written by a BER
  habit would be refused: the strictness is the DER rule of RFC 6960 4.2.1.
- **Bounds**: 8 certificates in `certs`, 128 `SingleResponse`, 16 extensions per list, otherwise `Malformed`.
- **`keyUsage` of the responder** is not examined (RFC 6960 names only the extended key usage).
- **Errors never copy input** and name only the rule that failed.

## Unread

RFC 6960 4.4.2 to 4.4.9 beyond the first lines (CRL reference, archive cutoff, service locator, preferred signature
algorithms, extended revoke semantics); RFC 8954 itself (superseded by RFC 9654); RFC 9919 3.1 and 4.1, 6 to 8.

## Evidence

`tests/ocsp.rs`: responses built with `tests/support/ocsp_builder.rs`, a table verifier and a fake digest (one rule per
test, each run against mutants: `docs/notes/mutations-ocsp.md`); responses made once by Git's OpenSSL
(`tests/data/ocsp`, `docs/notes/oracles.md`) with the digests OpenSSL printed; hostile sweeps under `catch_unwind`.
`extras/certpath-tlskit/tests/ocsp.rs`: the same OpenSSL responses with real SHA-1, SHA-256, ECDSA P-256 and RSA-2048
verification. No third-party peer exists in the dev set (`AGENTS.md` invariant 10); agreement with OpenSSL's own verdicts
is recorded in `oracle.txt`, and the one difference (a responder without nocheck) is deliberate.
