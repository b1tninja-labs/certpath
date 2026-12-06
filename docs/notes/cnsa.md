# Algorithm profiles: CNSA 2.0 and CNSA 1.0 (`src/algorithm_profile.rs`), 2026-12-06

Owner goal: the CNSA 2.0 post-quantum algorithms. `Inputs::algorithm_profile` is opt-in; `Any` (the default) asks nothing, because RFC 5280
section 6 does not restrict algorithms. Nothing here verifies a signature: the profile reads algorithm identifiers and key encodings only.

## Sources and what they are

- The algorithm lists come from the NSA advisory PP-26-4956 (Tables I and II), which this repository's owner session read and recorded in
  `tlskit/docs/notes/cnsa2.md`. They were **not** re-read here.
- The certificate rules come from `draft-jenkins-cnsa2-pkix-profile-08`, an **Internet-Draft (Independent Submission, work in progress, not an RFC)**,
  read on 2026-12-06. Findings and refusals cite it as a draft.

## The profiles

| Profile | Signatures (certificate, CRL, OCSP) | Public keys | More |
|---|---|---|---|
| `Any` | any | any | nothing |
| `Cnsa2` | `id-ml-dsa-87`, parameters absent | ML-DSA-87; ML-KEM-1024 in the target certificate only | x509kit's `cnsa2::lint_cnsa2`: every MUST finding refuses (`Reason::Cnsa2Profile`) |
| `Cnsa2FirmwareSigning` | the `Cnsa2` ones, and HSS/LMS, XMSS, XMSS^MT | the `Cnsa2` ones, and the keys of those three | no certificate rules (the draft is a TLS and PKIX profile; LMS and XMSS are not in it) |
| `Cnsa1` | ECDSA with SHA-384; RSA PKCS #1 or PSS with SHA-384 or SHA-512 | EC key on P-384; RSA (or RSASSA-PSS) key of 3072 bits or more | every post-quantum key is refused |

The firmware allowance is separate on purpose: advisory Table I approves LMS and XMSS for signing firmware and software only, and
RFC 9802 §3 says stateful hash-based keys are not appropriate for general use.

## Where it applies

- `validate`: for every certificate (`Step::Algorithm`): the anchor's key (first certificate only), then the signature algorithm
  (`Reason::AlgorithmNotAllowed`), then the subject key (`Reason::KeyNotAllowed`; an ML-KEM-1024 key is allowed only in the last certificate), then
  under `Cnsa2` the draft's certificate rules. This is before the signature is verified.
- CRLs: `CrlChecker` takes its inputs' profile; a CRL whose signature algorithm or signer key is not allowed is not used, so the
  certificate's status is unknown (`Reason::RevocationUnknown` under `HardFail`). The CRL issuer's own path is validated by `validate` under the same inputs.
- OCSP: `ocsp::Expected::algorithm_profile`: `Error::AlgorithmNotAllowed` (response signature, delegated responder certificate's
  signature algorithm), `Error::KeyNotAllowed` (issuer key, delegated responder key).

## Decisions and limits

- `Cnsa1`: ECDSA with SHA-512 is refused (Table II names SHA-384); RSA accepts SHA-384 and SHA-512 (the owner's brief said "SHA-384+"). Only the PSS hash is read, not its mask hash. A P-521 key is refused: the advisory text as recorded names P-384 for the suite; "P-384 or P-521" appears only in the not-approved list of the owner's note, whose meaning was not verified.
- `Inputs` gained a public field: a struct literal of `Inputs` no longer compiles (use `Inputs::new`). `ocsp::Expected` too. `Step`, `Reason` and
  `ocsp::Error` are `non_exhaustive`. A published crate: this is a minor-version change at the next release, not made here.
- "Self-signed" in the draft's rules is x509kit's approximation (identical issuer and subject encodings).
- The draft's processing of `policyMappings`, `policyConstraints` and `inhibitAnyPolicy` (§7.2) is what `validate` always does (RFC 9618); nothing was added.
- The adapter `extras/certpath-tlskit` answers `Unsupported` for ML-DSA until tlskit verifies it: open row in `ROADMAP.md` M12.
