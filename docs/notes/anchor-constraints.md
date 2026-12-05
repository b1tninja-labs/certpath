# Constraints carried by an anchor certificate

Read (2026-12-04, through `rfc_read`): RFC 5280 6.2 paragraphs 1 to 3; RFC 6818 4 (recorded earlier); RFC 5937 2, 3.1 to 3.5
and 4 (lines 146-348). RFC 5937 is INFORMATIONAL, current, no errata. RFC 5914 (the `TrustAnchorInfo` format) was read 2026-12-05
and is built: an anchor is a name and a key, a certificate, or a `TrustAnchorInfo`, whose `CertPathControls` are always
enforced and replace the extensions they correspond to (`docs/notes/trust-anchor-info.md`).

## The choice

RFC 5280 6.2 paragraph 3 leaves the constraints of a self-signed anchor certificate to the implementation ("free to
process or ignore"). certpath ignores them by default, and the caller opts in with
`Inputs::anchor_constraints = AnchorConstraints::Enforce`, which is `enforceTrustAnchorConstraints` of RFC 5937 3.1. The
anchor must have been built with `TrustAnchor::from_certificate`; an anchor built from a name and a key
(`TrustAnchor::new`) has no certificate and nothing to map.

## What `Enforce` does (RFC 5937 3.2, in `PathState::initialise`)

The mapping happens **into the initial inputs**, in the one function that builds the 6.1.2 state, and nowhere else.
`tests/anchor_constraints.rs` shows each mapping equal to the same inputs written by hand with the anchor ignored.

| Anchor extension | Initial input |
|---|---|
| `nameConstraints` | `initial-permitted-subtrees` intersected, `initial-excluded-subtrees` united (the 6.1.4 (g) folding, applied to the anchor's extension after the caller's `names`) |
| `certificatePolicies` | `user-initial-policy-set` intersected with the caller's; an anchor that names `anyPolicy` restricts nothing |
| `inhibitAnyPolicy` present | `initial-any-policy-inhibit` is true (RFC 5937 2 paragraph 3: presence, whatever the value) |
| `policyConstraints` with `requireExplicitPolicy` | `initial-explicit-policy` is true (presence, whatever the value) |
| `policyConstraints` with `inhibitPolicyMapping` | `initial-policy-mapping-inhibit` is true (presence) |
| `basicConstraints` with `pathLenConstraint` | `max_path_length` is that value instead of `n` (3.2 last bullet; it is not an input of RFC 5280, 4 paragraph 2) |

The presence rule makes `requireExplicitPolicy` of 5 as strict as 0: RFC 5937 says so, and the code follows the text.
An anchor extension that does not decode, or a critical extension the crate does not recognise, refuses the path with
`Step::Inputs` at position 0 (RFC 5937 2 paragraph 2: "MUST reject" when the constraints are enforced). The anchor's
signature, validity and key usage are never examined.

## Not built

RFC 5937 3.2 first bullet (a trust anchor must have a subject name) holds by construction. `TrustAnchorInfo`
(`CertPathControls`, RFC 5914) is read since 2026-12-05 and is not part of the opt-in. Additional constraint types (CMS content constraints, authority clearance) are
not processed.
