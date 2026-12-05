# Revocation: CRL checking over caller-supplied CRLs

Written 2026-12-04. `src/crl.rs` implements RFC 5280 6.1.3 (a) (3) by the algorithm of 6.3 over CRLs the caller hands in;
`src/revocation.rs` keeps the caller trait, the status type, the missing-information policy, the OCSP input records
and the `noRevAvail` / `ocsp-nocheck` skip. Sources and line numbers are in `docs/sources.md` ("Revocation" section).
Certpath fetches nothing: where 6.3.3 (a) says to obtain a newer CRL, the answer is "no applicable CRL". What to fetch, and which of the
CRLs fetched to use, is `certpath::crl_select` (no I/O, `docs/notes/fetch.md`), and the fetching is the extras package
`extras/certpath-fetch`, which hands the checker the CRLs it obtained.

## Shape

- `CrlChecker` implements `RevocationStatus`, so it goes in the `revocation` argument of `validate`. It is built from
  the path, the anchor, the `Inputs`, the verifier and a `CrlSet` (a slice of `CrlInput`). `assess` returns the
  detailed `Assessment` (`NotRevoked`, `Revoked(reason)`, `Undetermined(cause)`); `status` maps it through the
  caller's `MissingInfo` policy.
- **No source, no checking.** A caller that passes `AssumeNotRevoked` (or its own trait object) gets exactly what it
  gave: nothing is checked. Supplying a `CrlChecker` is supplying a source; the default policy is then
  `MissingInfo::HardFail`: a certificate with no applicable CRL fails with `Reason::RevocationUnknown`. `SoftFail` maps
  undetermined to not revoked. A revoked answer is never softened.
- A `CrlInput` is the DER plus how to establish the issuer's key: empty `issuer_path` means "signed by the key that
  signed the certificate being checked" (the CA's own CRL); otherwise a path from the same anchor whose last
  certificate is the CRL issuer's (6.3.3 (f)), validated with `validate` at the validation time with the caller's
  verifier and a nested checker over the same CRLs.
- The OCSP side is an input type, `OcspRecord`, and (since 2026-12-05) a checker that produces it: `ocsp::check_response` (`docs/notes/ocsp.md`) reads and verifies a response and yields the record. The revocation code takes records as data: `OcspRecord` (certificate DER, `good`/`revoked`/`unknown`, `thisUpdate`,
  optional `nextUpdate`, optional caller `max_age`). The caller may build a record by hand or get it from `ocsp::check_response`. A current `revoked` wins; a current `good` only stands in
  for a CRL answer that could not be had; an `unknown`, stale or not-yet-valid record is nothing.

## What 6.3.3 steps are implemented

(a) the supplied CRL must be current (`thisUpdate <= time <= nextUpdate`, inclusive); a CRL past `nextUpdate` is used
only together with a current delta when use-deltas is set and the certificate or the CRL carries `freshestCRL`
((a)(1)(i)). (b) issuer and scope: cRLIssuer in the DP requires an indirect CRL whose issuer is one of its names, else
the CRL issuer is the certificate issuer; IDP distributionPoint against the DP names (or the cRLIssuer names when the DP
has no `distributionPoint`, or the issuer name and `issuerAltName` for the assumed DP); `onlyContainsUserCerts`,
`onlyContainsCACerts`, `onlyContainsAttributeCerts` never. (c) delta scope: same issuer, same IDP (identical DER), same
authority key identifier (identical DER), 5.2.4 (c) and (d) on the CRL numbers. (d), (e) reasons masks. (f) the signer's
certificate: version 3 needs `keyUsage` present with `cRLSign` (RFC 10007 4 amends the RFC 5280 text, which checked only
when present); (g), (h) signatures; (i), (j), (k) entries, `removeFromCRL` clearing, `certificateHold` revoking; (l) the
mask union. After the certificate's DPs, the assumed DP of paragraph 35 over every supplied CRL.

## Decisions where the text leaves room (all fail closed)

- **No `nextUpdate`** (5.1.2.5 paragraph 2: "not specified by this profile"): the CRL is not used.
- **`thisUpdate` after the time**: not used. 6.3.3 is silent on it; a CRL issued in the validation time's future says
  nothing about then.
- **A critical CRL or CRL entry extension this module does not process**: the CRL is not used for any certificate
  (5.2 paragraph 1, 5.3 paragraph 1). Processed: authority key identifier, issuerAltName, cRLNumber, deltaCRLIndicator,
  IDP, freshestCRL, AIA (CRL); reason code, invalidity date, certificate issuer, hold instruction (entries). An
  extension x509kit could not parse makes the CRL unusable.
- **`removeFromCRL` in a complete CRL** (5.3.1 paragraph 2: only in delta CRLs): the complete CRL is not used. In the
  RFC 5280 text step (k) would silently clear the entry.
- **`certificateIssuer` entry extension in a CRL that is not indirect**: the CRL is not used (attribution is ambiguous).
- **Delta needed and absent**: with use-deltas set and `freshestCRL` in the certificate or the complete CRL, a complete
  CRL with no applicable current delta can still revoke (an entry stands) but cannot clear the certificate:
  `Cause::DeltaRequired`. 6.3.3 (a) (2) says to obtain the delta; certpath cannot.
- **Which delta** (in the checker; `crl_select::select` chooses the same way, and `crl_select::pointers` and `crl_pointers` give the URIs to fetch from): certpath does not match the `freshestCRL` distribution point to the delta CRL (the text reads "obtain a
  delta CRL ... as specified in 5.2.4", and the combination rules of 5.2.4 are those checked). Among the deltas that
  satisfy 5.2.4 (a) to (d), 6.3.3 (c) and are current, the one with the latest `thisUpdate` is used (5.2.4 paragraph 23).
- **`invalidityDate` and `revocationDate`** decide nothing (6.3.3 (j) looks at the entry only). A revocation date after
  the validation time still revokes: the RFC algorithm has no date test; a caller validating in the past gets the
  verdict of a CRL that is current at that time.
- **`noRevAvail` and `ocsp-nocheck` skip** (RFC 9608 4) only when the value is the DER NULL and the certificate is not a CA
  by its basicConstraints (9608 2: MUST NOT be in a CA certificate).
- **`noRevAvail` misuse** (RFC 9608 3, 2026-12-05): a certificate that carries `noRevAvail` (value NULL) and is a CA, or carries
  cRLDistributionPoints, freshestCRL or an `id-ad-ocsp` access method, is invalid: `Step::Revocation`,
  `Reason::NoRevAvailMisused`, before the caller's lookup is asked. Read through x509kit's profile lint
  (`NoRevAvailInCa`, `NoRevAvailWithRevocationInfo`); an extension the lint cannot decode beside `noRevAvail` counts as
  misuse, since the lint cannot say what it was. Until then only the CA case was refused the skip, and the pointer cases
  were skipped. `ocsp-nocheck` is not subject to RFC 9608 3 and keeps the old rule (a CA is checked as usual).
- **Name comparison** is the crate's `names` module (ASCII subset; anything else is "not the same", so the CRL is not
  applicable). General names other than directory names are compared by identical content (5.2.5 paragraph 5 says the
  certificate and the CRL use the identical encoding).

## Known gaps

- **`nameRelativeToCRLIssuer`** is matched only relative against relative (identical RDN); a relative name against a full
  name is not built (the CRL is not used). 4.2.1.13 paragraph 6 says CAs SHOULD NOT use it.
- **The revocation status of the certificates in an `issuer_path` is checked by the same checker** one level deeper (at
  most 3 levels; beyond that the CRL is not used). PKITS 4.4.21 needs it: the CRL signing certificate is revoked by the
  root's CRL. The key usage check of a CRL signed by the anchor's own key needs
  `with_anchor_certificate`; without it that check cannot be made (an anchor is a name and a key).
- **Cost**: each `assess` reads every supplied CRL again (a pass over the entries per CRL per certificate); there is no
  cache. A caller with large CRLs should pass only the CRLs for the issuer.
- **Path validation of the CRL issuer is `validate` only**: 6.3.3 (f) says "the same trust anchor"; the anchor is the one the
  checker was given.
- **OCSP response parsing and verification** (RFC 6960): built in `src/ocsp.rs`; its gaps (locally trusted responders, responder revocation checking) are in `docs/notes/ocsp.md`.
- **Unread**: RFC 5280 5.2.6 (freshestCRL) text and 5.2.7; RFC 6960 4.4.4 to 4.4.9 (the rest is read, `docs/notes/ocsp.md`).

## Evidence

`tests/crl.rs`: hand-built chains and CRLs (`tests/support/crl_builder.rs`), a table verifier for the signatures, the
OpenSSL-built chain of `tests/data/chains/crl` (oracle verdicts in `oracle.txt`, labelled in `oracles.md`), a hostile
sweep under `catch_unwind`. `tests/conformance.rs`: PKITS 4.4, 4.14, 4.15 (66 cases; the table is pkix's record of
PKITS.pdf, second-hand: `tests/data/pkits_crl_cases.tsv`). Every test was run against a mutant of the code and failed
(`docs/notes/mutations-revocation.md`).
