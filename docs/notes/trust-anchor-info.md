# RFC 5914 trust anchor formats (`certpath::trust_anchor_info`)

Written 2026-12-05 (backlog B6). `src/trust_anchor_info.rs` reads the three structures of RFC 5914 from DER and turns them
into the `TrustAnchor` that `validate` takes. The mapping of the controls into the initial inputs is the one RFC 5937 3.2
defines for the extensions of an anchor certificate, which `docs/notes/anchor-constraints.md` records; this note adds only
what RFC 5914 says on top of it.

## What was read

Through `rfc_read` on 2026-12-05: RFC 5914 in full (sections 1 to 4 and Appendix A.1, A.2; the document has no section
about a CMS wrapper beyond one paragraph of section 3, and **no worked example**, so there is no test vector to take from
it), its errata (one verified, 2667, on the ASN.1 import of the CMS content type in A.1, which touches nothing certpath
reads), and RFC 5937 section 2 again (paragraphs 1 to 3). `rfc_info`: RFC 5914 is PROPOSED STANDARD and current; RFC 5937 is
INFORMATIONAL and current. The task description named "section 4" for the list; the list is section 3 and section 4 is
Security Considerations.

## The syntax, as the module has it (A.1, `IMPLICIT TAGS`)

```
TrustAnchorInfo ::= SEQUENCE {
  version   TrustAnchorInfoVersion DEFAULT v1,   -- INTEGER { v1(1) }
  pubKey    SubjectPublicKeyInfo,
  keyId     KeyIdentifier,                       -- OCTET STRING
  taTitle   TrustAnchorTitle OPTIONAL,           -- UTF8String (SIZE (1..64))
  certPath  CertPathControls OPTIONAL,
  exts      [1] EXPLICIT Extensions OPTIONAL,
  taTitleLangTag [2] UTF8String OPTIONAL }
CertPathControls ::= SEQUENCE {
  taName Name, certificate [0] Certificate OPTIONAL, policySet [1] CertificatePolicies OPTIONAL,
  policyFlags [2] CertPolicyFlags OPTIONAL, nameConstr [3] NameConstraints OPTIONAL,
  pathLenConstraint [4] INTEGER (0..MAX) OPTIONAL }
TrustAnchorChoice ::= CHOICE { certificate Certificate, tbsCert [1] EXPLICIT TBSCertificate, taInfo [2] EXPLICIT TrustAnchorInfo }
TrustAnchorList ::= SEQUENCE SIZE (1..MAX) OF TrustAnchorChoice
```

Because the module is `IMPLICIT TAGS`, `[0] Certificate`, `[1] CertificatePolicies`, `[3] NameConstraints` replace the
`SEQUENCE` tag by a context tag (`A0`, `A1`, `A3`), and `[2] CertPolicyFlags` and `[4] INTEGER` are primitive (`82`, `84`). The decoders
of x509kit read a whole `SEQUENCE`, so each of the four constructed ones is copied once with its identifier octet put back
to `30` (the signature of an embedded certificate covers its `tbsCertificate`, which is not touched). The two explicit
tags (`exts`, and `tbsCert` and `taInfo` inside the choice) keep their `A1` and `A2`.

## What is checked

| Statement | RFC 5914 | Error |
|---|---|---|
| DER, a single element, at most 16 MiB, at most 32 levels | A.1 (DER is the module's encoding) | `TooLarge`, `NotDer` |
| version: the default is not encoded, 1 is the only version | 2.1; X.690 11.5 | `DefaultVersionEncoded`, `UnsupportedVersion` |
| `pubKey` is a `SubjectPublicKeyInfo` | 2.2 | `BadPublicKey` |
| `taTitle` is UTF-8 of 1 to 64 characters, `taTitleLangTag` is UTF-8 | 2.4 | `BadTitle` |
| `taName` is a name and is not empty | 2.5 paragraph 3 (MUST NOT be empty) | `BadName` |
| an embedded certificate has the subject `taName`, the key `pubKey`, and the subject key identifier `keyId` if it has one | 2.5 paragraph 4 (MUST) | `BadCertificate`, `CertificateMismatch` |
| `policySet` is a non-empty `CertificatePolicies`, no policy twice (RFC 5280 4.2.1.4), **no `policyQualifiers`**, at most 1024 policies | 2.5 paragraph 14 (MUST NOT include) | `BadPolicySet` |
| `policyFlags` is a DER named bit list of at most three bits | 2.5 paragraph 15 (`CertPolicyFlags`) | `BadPolicyFlags` |
| `requireExplicitPolicy` is false when `policySet` is absent | 2.5 paragraph 18 (MUST be set to FALSE) | `ExplicitPolicyWithoutPolicySet` |
| `nameConstr` is a `NameConstraints` | 2.5 paragraph 23 | `BadNameConstraints` |
| `pathLenConstraint` is not negative; one beyond a `u64` is read as no path is that long | 2.5 paragraph 24 (MUST be greater than or equal to zero) | `BadPathLength` |
| `exts` is a non-empty extension list without duplicates, `critical` DER, at most 256 | 2.6; RFC 5280 4.2 | `BadExtensions` |
| a list has 1 to 10,000 entries | 3 (`SIZE (1..MAX)`) | `ListError { index, error: ListSize }` |
| a `taInfo` without `certPath` gives no anchor | 2.5 paragraph 2 | `NoCertPathControls` |

A rule the text puts on the producer ("MUST be set to FALSE", "MUST NOT include") is refused on reading: an anchor is trust
input, and a structure that breaks the producer's rules is a reason not to trust it. `Error` and `ListError` are fixed
values; no input is copied into one.

## What the controls do

- **Always enforced** for a `TrustAnchorInfo` anchor, whatever `Inputs::anchor_constraints` says (RFC 5914 2.5 paragraph 4 "Values
  defined in these TrustAnchorInfo fields are always enforced", RFC 5937 2 paragraph 2 "MUST be processed ... in all cases").
  This differs from an anchor certificate, whose constraints are free to ignore (RFC 5280 6.2 paragraph 3) and are ignored by
  default. A caller who wants only the name and key builds `TrustAnchor::new(info.controls().unwrap().name(), info.public_key())`.
- `nameConstr` to `initial-permitted-subtrees` (intersection) and `initial-excluded-subtrees` (union), through the same
  `NameConstraintState::apply_extension` that 6.1.4 (g) uses.
- `policySet` to `user-initial-policy-set` by intersection with the caller's; absent, or naming `anyPolicy`, restricts nothing
  (2.5 paragraph 14: absent is `any-policy`).
- `policyFlags` to `initial-policy-mapping-inhibit`, `initial-explicit-policy`, `initial-any-policy-inhibit`: a set flag is
  ORed into the caller's input, so the caller can only make the path stricter (2.5 paragraph 25 lists the permitted
  tightenings; loosening is never possible).
- `pathLenConstraint` to `max_path_length` (2.5 paragraph 24; the RFC 5937 3.2 mapping).
- An embedded `certificate` is the anchor certificate. Its own extensions follow `Inputs::anchor_constraints`, except that a
  control replaces the extension it corresponds to (2.5 paragraph 4): `policySet` replaces `certificatePolicies`,
  `policyFlags` replaces both `policyConstraints` and `inhibitAnyPolicy` (the three flags are one field), `nameConstr`
  replaces `nameConstraints`, `pathLenConstraint` replaces the `pathLenConstraint` of `basicConstraints`. A control that is
  absent leaves the extension in force when the caller enforces certificate constraints.
- `exts` is not interpreted. An unrecognised critical extension refuses the path (`Step::Inputs`,
  `Reason::UnrecognisedCriticalExtension`, RFC 5937 2 paragraph 2). The four extensions that 2.6 says must not appear are ignored if
  they do (they are all recognised extensions, so the rule coincides with the classification of `critical::classify`).

## The three choices

- `certificate`: read as a certificate; `TrustAnchor::from_certificate`, constraints per `anchor_constraints`.
- `tbsCert`: a `TBSCertificate` without a signature. It is wrapped in a placeholder certificate (the `TBSCertificate`
  octets, its own `signature` algorithm identifier, a one-octet signature value) so that every existing reader and the whole
  RFC 5937 mapping apply to it unchanged. The signature is never examined: an anchor is trusted, not verified. Constraints per
  `anchor_constraints` (RFC 5937 2 paragraph 2 makes only `CertPathControls` unconditional).
- `taInfo`: a `TrustAnchorInfo`, controls always enforced.

## Not built

- CMS. RFC 5914 3 says a `TrustAnchorList` "can be protected using the SignedData structure" with content type
  `id-ct-trustAnchorList` (`trust_anchor_info::ID_CT_TRUST_ANCHOR_LIST`, from A.1). certpath has no CMS reader; the bytes given
  to `TrustAnchorList::decode` are the list. No PEM either: RFC 5914 defines none.
- The `keyId` value is not recomputed from `pubKey` (no hash here, `AGENTS.md` invariant 1); it is compared with the subject
  key identifier of an embedded certificate only.
- Extensions in `exts` are held, not interpreted.

## Evidence

`tests/trust_anchor_info.rs`: every field read; the anchor is the name and key; each control equal to the same inputs written
by hand (name constraints, policySet, the three flags, pathLenConstraint, with `Inputs::anchor_constraints` at its default
and set); the embedded certificate agreeing and yielding to the controls; `exts`; the three choices and the list; the size
limits; one refusal for every row of the table above with the nearest accepted encoding; the errors carry no input; a hostile
sweep (every truncation and three single-octet changes at every position of a list holding all three alternatives with
every control, and 2000 pseudo-random inputs, each read and then validated under `catch_unwind`). OpenSSL 3.5.6 has no
reader for `TrustAnchorInfo` (`openssl list -commands` on 2026-12-05 shows none that reads or writes the format; `asn1parse` reads any DER but knows nothing of its meaning), so there is no differential run and the evidence is the syntax of Appendix A, the statements of section 2, and
the equivalences above. `compliance::trust_anchor_info_is_read_for_cert_path_controls` states the whole through the public entry
point. Mutants: `docs/notes/mutations-profile-ta.md`.
