# certpath roadmap: the obligation matrix and the open decisions

Written 2026-12-04. `certpath` is a Rust library crate, a first-party RFC 5280 section 6 certification path validator with
no I/O and no third-party dependency; `PLAN.md` holds the scope and the ladder. Rows are `Status | Obligation | Anchor |
Test`, the grammar `projecthub sync` reads for Rust projects, as in `tlskit`. `tests/roadmap_rows.rs` enforces that
every row names a test that exists.

Status:

- `[ok]` the named tests exist and pass.
- `[open]` not built; the named test is an `#[ignore = "not implemented: ..."]` stub under `tests/`. Fill the stub in
  when the row is built; never delete it.

Status as of this revision (2026-12-04): **M1 to M5 in part are built.** The `[ok]` rows each name tests that fail when the
behaviour regresses (one mutant at a time, recorded in `docs/notes/robustness.md`). Still stubs: the policy decoders and
the whole of M6 (name constraints), M7 (policy), M9 (hostname), the state-variable struct and the policy and subtree
inputs of M2, the Unicode tables and non-ASCII names of M3, the noRevAvail skip of M4, the entry-point row of M8, and
the corpora of M10 other than PKITS and the real certificates (which run in `extras/certpath-tlskit` and, for PKITS,
only with the corpus present).

## Row identity

`projecthub` derives a row's id from its Obligation cell: the words are the lower-cased runs of `[a-z0-9]`; the id is
the first six words (cut at 40 characters) followed by six hex digits of the SHA-1 of the first 80 characters of the
words joined by single spaces. `tests/roadmap_rows.rs` computes the same id with a std-only SHA-1 of its own (written
from RFC 3174, the crate has no dependency and no SHA-1) and requires it to be unique. The start of an Obligation is
therefore its name: do not reword the first 80 normalised characters of a row that has an issue; edit after them. When
a row is partly built, leave the open row's start alone and put the finished slice in a new `[ok]` row. A cell must not
contain an unescaped `|` (write `\|`), and an `[ok]` row must name a test. `docs/notes/roadmap-rows.md` records what
`projecthub` reads and what it does not. The id function was checked against `projecthub`'s own on three rows pinned in
`tests/roadmap_rows.rs`, copied from tlskit's pinned values; it was not run against `projecthub` for certpath's rows.

## Obligations

Rows are grouped by milestone; `projecthub sync` would turn each row into one issue, so each row is one obligation with
its anchor (a specification section) and its test, and its dependencies are written at the end of the Obligation cell as
`Depends on:` followed by test names (a test name identifies a row). A milestone is a group of rows that can close
together; dependencies may point to an earlier milestone, never a later one (`tests/roadmap_rows.rs` checks this).

Anchor convention: "(read)" after a section means its text was read through `primarysource` on 2026-12-04 and
`docs/sources.md` gives the `cite:` label; "(outline only)" means the number was listed by `rfc_outline` and the text is
unread, so the implementer reads it first; "(status only)" means `rfc_info` was the only call. Nothing in the matrix is
from memory.

### M0 Spine

The matrix, its check, the sources, the build constraints. Nothing here validates a path.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | The matrix check: every row of this table names a test that exists, open rows start with an ignored stub, row ids derived by the projecthub rule (computed with a std-only SHA-1 inside the test, written from RFC 3174 section 4 to 6) are unique, a test is named by one row, every Depends on entry names a test of the same or an earlier milestone, and every backticked path in an Anchor cell exists. Depends on: nothing. | RFC 3174 §4, §5, §6.1, §7.3 (read); RFC 6234 (status only, updates RFC 3174); `docs/notes/roadmap-rows.md` | `roadmap_rows::roadmap_rows_match_the_test_suite`; `roadmap_rows::derived_id_matches_the_projecthub_rule`; `roadmap_rows::sha1_matches_the_rfc_3174_vectors`; `roadmap_rows::dependency_check_rejects_a_forward_edge`; `roadmap_rows::table_shape_problems_are_reported`; `roadmap_rows::names_a_test_follows_projecthub` |
| [ok] | The crate is no_std plus alloc, with no std path in src, no dependency of any kind yet, and the MSRV (1.85) is the same in Cargo.toml, clippy.toml, docs/msrv.md and the CI workflow. Depends on: nothing. | `docs/msrv.md`; `docs/layout.md`; `.github/workflows/ci.yml` | `nostd::library_source_names_no_std_path`; `nostd::msrv_is_declared_consistently`; `nostd::manifest_has_no_third_party_dependency` |
| [ok] | Every RFC named in an Anchor cell of this matrix has an entry in docs/sources.md, and every docs/notes file is listed in docs/layout.md. Depends on: nothing. | `docs/sources.md`; `docs/layout.md` | `docs_sync::every_rfc_in_the_matrix_is_in_sources`; `docs_sync::every_note_is_listed_in_layout` |

### M1 Reading

The certificate view and the extension decoders certpath needs on top of x509read, which returns extension values undecoded.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Path dependencies on the sibling crates berkit and x509read (and, behind the verifier adapter row, tlskit) are declared with relative paths that resolve from a fresh checkout of the workspace, and CI checks the siblings out beside this repository. Built 2026-12-04: the crate is named x509kit now, which is committed and public (the row start keeps the old name `x509kit` so its derived id stays stable); the tlskit adapter is `extras/certpath-tlskit`, a separate package (D4). Depends on: nothing. | PORTFOLIO.md certpath row (not a path here); `docs/notes/dependencies.md` | `build::path_dependencies_resolve_from_a_fresh_checkout` |
| [ok] | A certificate view over x509read::Certificate exposing tbsCertificate and signatureValue octets, the signature algorithm identifiers, version, issuer, subject, validity, subjectPublicKeyInfo and the extension iterator, borrowing from the caller's DER with nothing re-encoded. (Built on x509kit; the row start keeps the old name `x509kit` so its derived id stays stable.) Depends on: build::path_dependencies_resolve_from_a_fresh_checkout. | RFC 5280 §6.1.3 step (a)(1) (read); RFC 5280 §4.1 (outline only); `docs/notes/path-algorithm.md` | `reader::certificate_view_borrows_the_input` |
| [ok] | An extension lookup by OID that returns the criticality and value, treats an absent critical as FALSE, and reports an extension x509kit could not parse as such, never as absent. Depends on: reader::certificate_view_borrows_the_input. | RFC 5280 §4.2 ¶1, ¶2 (read); `docs/notes/extensions.md` | `reader::extension_lookup_reports_unparsed_extensions` |
| [ok] | The OID constants the algorithm consults: id-ce basicConstraints 19, keyUsage 15, subjectAltName 17, policyMappings 33, nameConstraints 30, policyConstraints 36, extKeyUsage 37, inhibitAnyPolicy 54, and anyPolicy 2.5.29.32.0, each checked against the text read; certificatePolicies is outline-confirmed only. Depends on: nothing. | RFC 5280 §4.2.1.3, §4.2.1.5, §4.2.1.6, §4.2.1.9 to §4.2.1.12, §4.2.1.14 (read); `docs/notes/extensions.md` | `oids::extension_oids_match_rfc_5280` |
| [ok] | BasicConstraints decoder: cA DEFAULT FALSE (an encoded default is a DER error), pathLenConstraint non-negative, both fields optional. Depends on: reader::extension_lookup_reports_unparsed_extensions. | RFC 5280 §4.2.1.9 (read) | `reader::basic_constraints_decoded` |
| [ok] | KeyUsage decoder: the nine named bits as a BIT STRING, a missing trailing bit read as unset, keyCertSign (bit 5) queryable. Depends on: reader::extension_lookup_reports_unparsed_extensions. | RFC 5280 §4.2.1.3 ¶1 to ¶11 (read; ¶12 onward not read); X.690 §11.2.2 through berkit | `reader::key_usage_decoded` |
| [ok] | GeneralName and GeneralNames decoder for all nine choices; iPAddress is 4 or 16 octets in subjectAltName and 8 or 32 in a name constraint, any other length is an error; the otherName type-id is returned and its value left undecoded. Depends on: reader::extension_lookup_reports_unparsed_extensions. | RFC 5280 §4.2.1.6 ¶5, ¶17, ¶18; §4.2.1.10 ¶12 (read) | `reader::general_names_decoded` |
| [ok] | NameConstraints decoder: permittedSubtrees and excludedSubtrees as GeneralSubtrees (size 1 or more), base GeneralName, minimum default 0, maximum optional; a value other than min 0 and max absent is flagged so the processor can process or reject it. Depends on: reader::general_names_decoded. | RFC 5280 §4.2.1.10 ¶5, ¶15 to ¶18 (read) | `reader::name_constraints_decoded` |
| [open] | CertificatePolicies decoder: a sequence of PolicyInformation, each a policy OID and optional qualifiers kept as raw octets, duplicates detected; anyPolicy recognised. Depends on: reader::extension_lookup_reports_unparsed_extensions, oids::extension_oids_match_rfc_5280. | RFC 5280 §4.2.1.4 (outline only, text not read: read it first); RFC 5280 erratum 3579 (editorial); `docs/notes/extensions.md` | `reader::certificate_policies_decoded` |
| [open] | PolicyMappings decoder: pairs of issuerDomainPolicy and subjectDomainPolicy, at least one pair; the anyPolicy prohibition is checked by the policy step, not here. Depends on: reader::extension_lookup_reports_unparsed_extensions. | RFC 5280 §4.2.1.5 (read) | `reader::policy_mappings_decoded` |
| [open] | PolicyConstraints decoder: requireExplicitPolicy [0] and inhibitPolicyMapping [1] as SkipCerts (non-negative integers), each optional, an empty sequence flagged. Depends on: reader::extension_lookup_reports_unparsed_extensions. | RFC 5280 §4.2.1.11 (read) | `reader::policy_constraints_decoded` |
| [open] | InhibitAnyPolicy decoder: one SkipCerts integer, non-negative. Depends on: reader::extension_lookup_reports_unparsed_extensions. | RFC 5280 §4.2.1.14 (read) | `reader::inhibit_any_policy_decoded` |
| [ok] | ExtKeyUsage decoder: a non-empty sequence of KeyPurposeId OIDs with anyExtendedKeyUsage 2.5.29.37.0 recognised. Depends on: reader::extension_lookup_reports_unparsed_extensions. | RFC 5280 §4.2.1.12 (read) | `reader::extended_key_usage_decoded` |

### M2 Inputs and trust anchors

RFC 5280 section 6.1.1: the nine inputs, as typed values the caller fills. No clock and no store.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Path input: the prospective path of length n as certificates ordered from the one issued by the anchor to the target, n at least 1, the same certificate never twice, with an explicit upper bound on n. Built bound: `Inputs::max_path_len`, default 32. Depends on: reader::certificate_view_borrows_the_input. | RFC 5280 §6.1 ¶7 to ¶13; §6.1.1 (a) (read) | `inputs::path_is_ordered_unique_and_bounded` |
| [ok] | The validation time is a caller input and no code in the crate reads a clock; a path is validated at that time and at no other. Depends on: inputs::path_is_ordered_unique_and_bounded. | RFC 5280 §6.1 ¶4; §6.1.1 (b) (read) | `inputs::time_is_an_input_and_no_clock_is_read` |
| [ok] | Trust anchor information as four values (trusted issuer name, public key algorithm, public key, optional parameters) that the caller constructs directly. Depends on: reader::certificate_view_borrows_the_input. | RFC 5280 §6.1.1 (d) ¶5 to ¶9 (read); `docs/notes/path-algorithm.md` | `anchor::anchor_from_four_values` |
| [ok] | Trust anchor from a certificate: subject becomes the trusted issuer name and subjectPublicKeyInfo the algorithm, key and parameters; the certificate is not part of the path and its own signature, validity and extensions are not examined unless the caller asks. Depends on: anchor::anchor_from_four_values. | RFC 5280 §6.1.1 (d) ¶10; §6.1 ¶13; RFC 6818 §4 (read); RFC 9925 §4 ¶5 (read) | `anchor::anchor_from_a_certificate_uses_subject_and_key_only` |
| [open] | Constraints carried by an anchor certificate (name constraints, policy constraints, path length) are free to ignore: the default ignores them, and an opt-in maps them into the initial inputs, never into hidden state. Depends on: anchor::anchor_from_a_certificate_uses_subject_and_key_only. | RFC 5280 §6.2 ¶3; RFC 6818 §4 (read); RFC 5914 and RFC 5937 (not read) | `anchor::anchor_certificate_extensions_are_inputs_only_when_mapped` |
| [open] | Initial policy inputs: user-initial-policy-set (a set of OIDs or any-policy), initial-explicit-policy, initial-policy-mapping-inhibit and initial-any-policy-inhibit. Depends on: inputs::path_is_ordered_unique_and_bounded. | RFC 5280 §6.1.1 (c), (e), (f), (g) (read) | `inputs::initial_policy_inputs` |
| [open] | Initial name inputs: initial-permitted-subtrees and initial-excluded-subtrees per name type, with the empty permitted set for a type meaning any name of that type invalidates the path. Depends on: inputs::path_is_ordered_unique_and_bounded. | RFC 5280 §6.1.1 (h), (i) (read) | `inputs::initial_subtree_inputs` |
| [open] | The state variables of section 6.1.2 as one explicit struct initialised from the inputs: explicit_policy, inhibit_anyPolicy and policy_mapping start at 0 or n+1, max_path_length at n, working issuer name and key from the anchor. Depends on: inputs::initial_policy_inputs, inputs::initial_subtree_inputs, anchor::anchor_from_four_values. | RFC 5280 §6.1.2 (b) to (k) (read) | `inputs::state_variables_are_initialised_from_the_inputs` |

### M3 Name comparison

RFC 5280 section 7: how two names match. The DN rule needs Unicode string preparation, which has no first-party home yet (owner decision D3).

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | ASCII attribute value preparation: `PrintableString`, `UTF8String` and `IA5String` values made only of ASCII are prepared with the RFC 4518 steps (map with ASCII case folding, controls dropped, TAB to SPACE, NFKC and bidi no-ops for ASCII, insignificant space handling) as stored values and compared for caseIgnoreMatch; a value with a non-ASCII octet matches only a byte-identical value and is otherwise unsupported, and TeletexString, BMPString, UniversalString and NumericString follow the same rule. Depends on: nothing. | RFC 5280 §7.1 ¶1 to ¶6 (read); RFC 4518 §2.2, §2.4, §2.6.1 (read); RFC 3454 B.2 for A to Z (grep, read); RFC 4518 §2.1, §2.3, §2.5 (outline only) | `names::ascii_attribute_values_are_prepared` |
| [open] | Attribute value preparation: PrintableString and UTF8String values are prepared with the RFC 4518 six steps (transcode, map with case folding, normalize, prohibit, check bidi, insignificant space handling) and compared for caseIgnoreMatch; TeletexString, BMPString and UniversalString are optional and refused until a row builds them. Depends on: nothing. | RFC 5280 §7.1 ¶1 to ¶6 (read); RFC 4518 §2.1 to §2.6.1 (outline only, text not read); RFC 3454 (OBSOLETE, obsoleted by RFC 7564 and RFC 8264) | `names::attribute_values_are_prepared_as_stored_values` |
| [open] | The Unicode data tables stringprep needs (RFC 3454 tables, case folding B.2, normalization form KC data) are generated once from a named Unicode release outside the repository, committed as plain data with a checksum, and the generator's source is recorded; no table is typed from memory. Depends on: nothing. | RFC 5280 §7.1 ¶4 (read); RFC 4518 §2.2, §2.3, §2.4 (outline only); `docs/notes/names.md` | `names::stringprep_tables_have_a_recorded_origin` |
| [ok] | DN match: two DNs match when they have the same number of RDNs, matching RDNs appear in the same order, and two RDNs match when each attribute in one has a matching attribute in the other (types equal, values equal after preparation). Scope today: values that are ASCII only (owner decision D3); a differing pair with a non-ASCII value is `NameError::Unsupported`, never a silent mismatch. Depends on: names::ascii_attribute_values_are_prepared. | RFC 5280 §7.1 ¶8 (read); RFC 5280 erratum 7658 (editorial, link only) | `names::dn_matches_by_rdn_count_order_and_attributes` |
| [ok] | Self-issued test: a certificate is self-issued when subject and issuer match by the section 7.1 rules, and self-issued certificates are not counted for path length or name constraints. Depends on: names::dn_matches_by_rdn_count_order_and_attributes. | RFC 5280 §6.1 ¶15 (read) | `names::self_issued_is_decided_by_dn_match` |
| [ok] | domainComponent attributes compare as a case-insensitive exact match of the ASCII label, not by the DirectoryString rule. Scope today: labels that are ASCII only (owner decision D3); a differing pair with a non-ASCII value is `NameError::Unsupported`, never a silent mismatch. Depends on: nothing. | RFC 5280 §7.1 ¶7; §7.3 ¶2 (read); RFC 9549 §2.4 (read) | `names::domain_component_compares_case_insensitively` |
| [ok] | Subtree test for DNs: DN1 is within DN2 when DN1 has at least as many RDNs and matches DN2 after trailing RDNs of DN1 are ignored. Depends on: names::dn_matches_by_rdn_count_order_and_attributes. | RFC 5280 §7.1 ¶8 last sentence (read) | `names::dn_within_subtree_ignores_trailing_rdns` |
| [open] | dNSName comparison: case-insensitive exact match on the whole name for equality and label by label for subtrees; a label with octets outside ASCII does not match, and certpath converts no U-label (the A-label form is the stored form). Depends on: nothing. | RFC 9549 §2.3 (read, replaces RFC 5280 §7.2); RFC 5280 §7.2 ¶7 (read) | `names::dns_name_compares_case_insensitively_by_label` |
| [open] | rfc822Name comparison: local-part an exact match and host-part a case-insensitive ASCII match; a SmtpUTF8Mailbox otherName is compared the same way once RFC 9598 is read. Depends on: nothing. | RFC 9549 §2.5 (read); RFC 5280 §7.5 (read, replaced); RFC 9598 (status only) | `names::rfc822_name_compares_local_exactly_and_host_by_ascii_case` |
| [open] | uniformResourceIdentifier host extraction for constraints: the host of the authority component when it is a fully qualified domain name; a URI with no authority or with an IP address host is reported as not constrainable, so the name constraint step can reject it. Depends on: nothing. | RFC 5280 §4.2.1.10 ¶6 (read); RFC 3986 (not read, read before building) | `names::uri_host_is_extracted_for_constraints` |
| [open] | iPAddress comparison: octet-for-octet equality of a SAN address and a reference address, and CIDR containment of an address in an address and mask constraint of 8 or 32 octets. Depends on: nothing. | RFC 5280 §4.2.1.10 ¶12; RFC 9525 §6.4 ¶1 (read) | `names::ip_address_equality_and_cidr_containment` |

### M4 Basic certificate processing

RFC 5280 6.1.3 step (a) and the state updates of 6.1.4 (c) to (f) and 6.1.5 (c) to (e): signature, validity, issuer chaining, key handoff, revocation as caller data.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Validity check: the certificate is acceptable when notBefore is at or before the time and the time is at or before notAfter, both ends inclusive. Depends on: inputs::time_is_an_input_and_no_clock_is_read. | RFC 5280 §6.1.3 (a)(2); §4.1.2.5 ¶3 (read) | `validity::period_is_inclusive_at_both_ends` |
| [ok] | Time decoding: UTCTime read as YYMMDDHHMMSSZ with YY at or above 50 meaning 19YY and below 50 meaning 20YY, GeneralizedTime as YYYYMMDDHHMMSSZ; both accepted for notBefore and notAfter; any other form (offsets, fractions, missing seconds) is refused. Depends on: reader::certificate_view_borrows_the_input. | RFC 5280 §4.1.2.5, §4.1.2.5.1, §4.1.2.5.2 (read) | `validity::utc_and_generalized_time_are_read_per_the_profile` |
| [ok] | The no-expiry notAfter 99991231235959Z is an ordinary time, with no special case. Depends on: validity::utc_and_generalized_time_are_read_per_the_profile. | RFC 5280 §4.1.2.5 ¶5, ¶6 (read) | `validity::the_no_well_defined_expiration_date_is_ordinary` |
| [ok] | Verifier trait: the caller (or the tlskit adapter) implements one fallible method taking the working key, the working key algorithm and parameters, the signature algorithm identifier, the signed octets and the signature, returning accepted, rejected or unsupported; certpath carries no cryptography. Depends on: reader::certificate_view_borrows_the_input. | RFC 5280 §6.1.3 (a)(1); §6.1.2 (g) to (i) (read); `docs/notes/signature-delegation.md` | `sig::verifier_trait_has_three_outcomes` |
| [ok] | Signature step: the octets passed to the verifier are the exact tbsCertificate encoding from the input, the signature is the signatureValue, and the algorithm is the one in the certificate; a rejected or unsupported answer fails the path at that index. Depends on: sig::verifier_trait_has_three_outcomes. | RFC 5280 §6.1.3 (a)(1) (read); RFC 5280 §4.1.1.1 to §4.1.1.3 (outline only) | `sig::signed_octets_are_the_input_tbs_encoding` |
| [ok] | id-alg-unsigned is never a valid path signature: a validator rejects it in the place of a signature in the path, and treating it as an unrecognised algorithm is the recommended way. Depends on: sig::signed_octets_are_the_input_tbs_encoding. | RFC 9925 §4 ¶1 to ¶4 (read) | `sig::unsigned_algorithm_is_rejected` |
| [ok] | Key handoff after a certificate: working_public_key, working_public_key_algorithm and parameters take the subject's values; with absent or NULL parameters the old parameters are kept when the algorithm is unchanged and set to null when it changes; the same at wrap-up for the target. The working key starts from the anchor (`anchor::anchor_from_four_values`); the explicit 6.1.2 state struct is not built, so the state variables are locals of `validate`. Depends on: sig::signed_octets_are_the_input_tbs_encoding. | RFC 5280 §6.1.4 (d), (e), (f); §6.1.5 (c), (d), (e) (read) | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| [ok] | Issuer chaining: certificate i has issuer equal to working_issuer_name by the DN match, and after certificate i the working issuer name becomes its subject; the first certificate chains to the anchor's trusted issuer name. Scope today: values that are ASCII only (owner decision D3); a differing pair with a non-ASCII value is `NameError::Unsupported`, never a silent mismatch. Depends on: names::dn_matches_by_rdn_count_order_and_attributes, anchor::anchor_from_four_values. | RFC 5280 §6.1.3 (a)(4); §6.1.4 (c); §6.1.2 (j); §6.1 ¶8, ¶9 (read) | `chain::issuer_must_equal_the_working_issuer_name` |
| [ok] | Revocation input: a caller trait answers revoked, not revoked or unknown for a certificate at the validation time; certpath fetches nothing and parses no CRL or OCSP response, and an unknown answer is a distinct failure the caller's policy maps. Depends on: inputs::path_is_ordered_unique_and_bounded. | RFC 5280 §6.1.3 (a)(3) (read); §6.3 (outline only, deliberately not built) | `revocation::caller_status_is_consulted_per_certificate` |
| [open] | Step (a)(3) is skipped for a certificate that carries the noRevAvail extension or the ocsp-nocheck extension. Depends on: revocation::caller_status_is_consulted_per_certificate. | RFC 9608 §4 (read); RFC 6960 (ocsp-nocheck OID not read); noRevAvail OID not read | `revocation::norevavail_and_ocsp_nocheck_skip_the_status_check` |

### M5 CA constraints and key usage

RFC 5280 6.1.4 (k) to (n) and the path length variable. Extended key usage is not part of section 6 and is an opt-in purpose check.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Basic constraints for certificates 1 to n-1: a version 3 certificate must carry basicConstraints with cA TRUE; a version 1 or 2 intermediate is rejected unless the caller says it is a CA by out-of-band means. Depends on: reader::basic_constraints_decoded, chain::issuer_must_equal_the_working_issuer_name. | RFC 5280 §6.1.4 (k) (read) | `basic::intermediate_must_assert_ca` |
| [ok] | Path length: max_path_length starts at n, is checked greater than zero and decremented for each non-self-issued certificate, and is lowered by a pathLenConstraint smaller than it. Depends on: basic::intermediate_must_assert_ca, names::self_issued_is_decided_by_dn_match. | RFC 5280 §6.1.2 (k); §6.1.4 (l), (m); §4.2.1.9 ¶3 (read) | `basic::path_length_is_checked_decremented_and_lowered` |
| [ok] | Key usage for certificates 1 to n-1: when a keyUsage extension is present the keyCertSign bit must be set. Depends on: reader::key_usage_decoded. | RFC 5280 §6.1.4 (n) (read) | `basic::key_cert_sign_is_required_when_key_usage_is_present` |
| [ok] | Target certificate usage hooks: the caller may require a key usage bit set or a purpose OID in extended key usage; both extensions apply independently and the certificate is usable only for a purpose consistent with both; anyExtendedKeyUsage is accepted as a match only when the caller allows it. Depends on: reader::extended_key_usage_decoded, reader::key_usage_decoded. | RFC 5280 §4.2.1.12 ¶7 to ¶9; §6.2 ¶2 (read); errata 5802 and 6414 (verified, on the bit lists) | `usage::purpose_check_is_opt_in_and_both_extensions_apply` |
| [ok] | No extended key usage chain rule is built: an intermediate's extended key usage does not limit leaves below it unless the caller sets a named opt-in policy. Depends on: usage::purpose_check_is_opt_in_and_both_extensions_apply. | RFC 5280 §4.2.1.12 ¶1 (read); `docs/notes/extensions.md` | `usage::intermediate_eku_does_not_restrict_by_default` |

### M6 Name constraints

RFC 5280 4.2.1.10 with 6.1.3 steps (b) and (c) and 6.1.4 step (g), as amended by RFC 9549.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Constraint state: permitted_subtrees and excluded_subtrees are kept per name type, initialised from the inputs, and an empty permitted set for a type makes any name of that type invalid. Depends on: inputs::initial_subtree_inputs, reader::name_constraints_decoded. | RFC 5280 §6.1.2 (b), (c); §6.1.1 (h), (i) (read) | `nameconstraints::state_is_kept_per_name_type` |
| [open] | Step (g)(1): a permittedSubtrees in certificate i replaces the permitted set of that name type by the intersection with the old one (example.com and foo.example.com gives foo.example.com; example.com and example.net gives empty); a type not listed is unchanged. Depends on: nameconstraints::state_is_kept_per_name_type. | RFC 5280 §6.1.4 (g)(1) (read) | `nameconstraints::permitted_subtrees_intersect` |
| [open] | Step (g)(2): excludedSubtrees in certificate i extends the excluded set by union; a type not listed is unchanged. Depends on: nameconstraints::state_is_kept_per_name_type. | RFC 5280 §6.1.4 (g)(2) (read) | `nameconstraints::excluded_subtrees_union` |
| [open] | Steps (b) and (c) are skipped for a self-issued certificate unless it is the last in the path; otherwise the subject DN and each subjectAltName name are checked against permitted and then excluded, critical or not. Depends on: nameconstraints::permitted_subtrees_intersect, nameconstraints::excluded_subtrees_union, names::self_issued_is_decided_by_dn_match. | RFC 5280 §6.1.3 (b), (c); §4.2.1.10 ¶2 (read) | `nameconstraints::self_issued_certificates_are_skipped_except_the_target` |
| [open] | Excluded wins: a name matching an excluded subtree is invalid whatever the permitted subtrees say, and restrictions apply only when a name of the constrained type is present. Depends on: nameconstraints::self_issued_certificates_are_skipped_except_the_target. | RFC 5280 §4.2.1.10 ¶1, ¶3 (read) | `nameconstraints::excluded_overrides_permitted` |
| [open] | directoryName constraints: applied to the subject DN when it is non-empty and to every directoryName in subjectAltName, with the section 7.1 comparison. Depends on: names::dn_within_subtree_ignores_trailing_rdns, nameconstraints::excluded_overrides_permitted. | RFC 5280 §4.2.1.10 ¶10, ¶11 (read) | `nameconstraints::directory_name_constrains_subject_and_san` |
| [open] | dNSName constraints: any name made by adding zero or more labels on the left of the constraint satisfies it (www.host.example.com satisfies host.example.com, host1.example.com does not). Depends on: names::dns_name_compares_case_insensitively_by_label, nameconstraints::excluded_overrides_permitted. | RFC 5280 §4.2.1.10 ¶8 (read) | `nameconstraints::dns_name_subtree_by_labels` |
| [open] | rfc822Name constraints: a host constraint matches every mailbox at that host, a constraint with a leading period matches every mailbox in subdomains but not at the bare domain, and the particular-mailbox form is no longer defined. Depends on: names::rfc822_name_compares_local_exactly_and_host_by_ascii_case, nameconstraints::excluded_overrides_permitted. | RFC 5280 §4.2.1.10 ¶7 (read); RFC 9549 §2.2 (read, removes the mailbox form) | `nameconstraints::email_constraints_by_host_and_domain` |
| [open] | Legacy email: when rfc822Name constraints exist and the certificate has no subjectAltName, the constraint applies to emailAddress attributes in the subject DN. Depends on: nameconstraints::email_constraints_by_host_and_domain. | RFC 5280 §4.2.1.10 ¶9 (read) | `nameconstraints::email_address_attribute_is_constrained_without_san` |
| [open] | URI constraints apply to the host part: a constraint with a leading period matches subdomains and not the bare domain, one without it names a host; a SAN URI without a fully qualified host (no authority, or an IP address) is rejected when a URI constraint applies. Depends on: names::uri_host_is_extracted_for_constraints, nameconstraints::excluded_overrides_permitted. | RFC 5280 §4.2.1.10 ¶6 (read) | `nameconstraints::uri_constraints_apply_to_the_host` |
| [open] | iPAddress constraints: an address and mask of 8 octets (IPv4) or 32 (IPv6); a SAN address is within the subtree when its masked bits equal the base; an address of the other family never matches; a mask that is not a contiguous prefix is refused as malformed (project choice, the RFC is silent). Depends on: names::ip_address_equality_and_cidr_containment, nameconstraints::excluded_overrides_permitted. | RFC 5280 §4.2.1.10 ¶12 (read) | `nameconstraints::ip_constraints_by_address_and_mask` |
| [open] | minimum and maximum: minimum zero and maximum absent are processed; other values in a critical extension for a name form that appears in a later certificate are processed or the certificate is rejected, and certpath rejects. Depends on: nameconstraints::state_is_kept_per_name_type. | RFC 5280 §4.2.1.10 ¶5 (read) | `nameconstraints::nonzero_minimum_or_present_maximum_is_rejected` |
| [open] | Name forms certpath does not constrain (x400Address, ediPartyName, registeredID, otherName): a critical name constraints extension that constrains such a form which appears in a later certificate is rejected, never ignored. Depends on: nameconstraints::state_is_kept_per_name_type. | RFC 5280 §4.2.1.10 ¶4, ¶14 (read) | `nameconstraints::unsupported_constrained_name_forms_are_rejected` |
| [open] | SmtpUTF8Mailbox in otherName is constrained by the same email rule once RFC 9598 section 3 is read; until then a constraint on it is an unsupported form. Depends on: nameconstraints::email_constraints_by_host_and_domain. | RFC 9549 §2.2 (read, mentions RFC 8398 and its replacement RFC 9598); RFC 9598 (status only, text not read) | `nameconstraints::smtp_utf8_mailbox_is_constrained_like_email` |

### M7 Policy processing

RFC 5280 6.1.2 to 6.1.5 policy steps, implemented as the valid_policy_graph of RFC 9618 (equivalent output, polynomial cost). The valid_policy_tree is not built.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | valid_policy_graph state: a directed acyclic graph, depth 0 holding one anyPolicy node with an empty qualifier set and expected set {anyPolicy}, with the four invariants (one node per policy per depth, anyPolicy expected set fixed, anyPolicy node has one anyPolicy parent, no node is child of both anyPolicy and another policy). Depends on: inputs::state_variables_are_initialised_from_the_inputs. | RFC 9618 §5.2 (read); RFC 5280 §6.1.2 (a) (read, replaced) | `policy::graph_starts_with_a_single_any_policy_node` |
| [open] | Step (d)(1)(i): for each policy P other than anyPolicy, parent nodes are those at depth i-1 whose expected set contains P; when any exist, one child P with qualifiers P-Q and expected set {P} is created with all of them as parents. Depends on: policy::graph_starts_with_a_single_any_policy_node, reader::certificate_policies_decoded. | RFC 9618 §5.3 (d)(1)(i) (read) | `policy::exact_match_creates_one_child_with_all_parents` |
| [open] | Step (d)(1)(ii): when there was no match and the graph has an anyPolicy node at depth i-1, a child P with parent that node is created. Depends on: policy::exact_match_creates_one_child_with_all_parents. | RFC 9618 §5.3 (d)(1)(ii) (read) | `policy::unmatched_policy_hangs_off_any_policy` |
| [open] | Step (d)(2): when anyPolicy is in the extension and inhibit_anyPolicy is above zero, or i is below n and the certificate is self-issued, each OID in some expected set at depth i-1 that has no node at depth i gets one child with the anyPolicy qualifiers and all its parents. Depends on: policy::unmatched_policy_hangs_off_any_policy. | RFC 9618 §5.3 (d)(2) (read) | `policy::any_policy_expands_when_not_inhibited` |
| [open] | Step (d)(3): nodes of depth i-1 or less without children are deleted repeatedly until none remain. Depends on: policy::any_policy_expands_when_not_inhibited. | RFC 9618 §5.3 (d)(3) (read) | `policy::childless_nodes_are_pruned_to_a_fixed_point` |
| [open] | Step (d) applies only when the certificatePolicies extension is present and the graph is not NULL. Depends on: policy::childless_nodes_are_pruned_to_a_fixed_point. | RFC 9618 §5.3 (d) (read) | `policy::step_d_is_skipped_for_a_null_graph` |
| [open] | Step (e): a certificate with no certificatePolicies extension sets the graph to NULL, and once NULL policy processing ceases. Depends on: policy::step_d_is_skipped_for_a_null_graph. | RFC 9618 §5.3 (e) (read); RFC 5280 §6.1.2 (a) (read) | `policy::missing_extension_nulls_the_graph` |
| [open] | Step (f): after certificate i either explicit_policy is above zero or the graph is not NULL, else the path fails. Depends on: policy::missing_extension_nulls_the_graph. | RFC 9618 §5.3 (f); RFC 5280 §6.1.3 (f) (read) | `policy::explicit_policy_requires_a_non_null_graph` |
| [open] | Step 6.1.4 (a): anyPolicy appearing as issuerDomainPolicy or subjectDomainPolicy in policyMappings fails the path. Depends on: reader::policy_mappings_decoded. | RFC 5280 §6.1.4 (a); §4.2.1.5 ¶3 (read) | `policy::mapping_to_or_from_any_policy_fails` |
| [open] | Step 6.1.4 (b)(1): with policy_mapping above zero, a depth-i node whose policy is an issuerDomainPolicy takes the mapped subjectDomainPolicy values as its expected set. Depends on: policy::mapping_to_or_from_any_policy_fails, policy::step_d_is_skipped_for_a_null_graph. | RFC 9618 §5.4 (b)(1) (read) | `policy::mapping_replaces_the_expected_set` |
| [open] | Step 6.1.4 (b)(2): with policy_mapping above zero and no depth-i node for the issuerDomainPolicy but an anyPolicy node at depth i, a child with the anyPolicy qualifiers and the mapped expected set is created. Depends on: policy::mapping_replaces_the_expected_set. | RFC 9618 §5.4 (b)(2) (read) | `policy::mapping_creates_a_node_under_any_policy` |
| [open] | Step 6.1.4 (b)(3): with policy_mapping equal to zero the depth-i node for each issuerDomainPolicy is deleted and childless nodes are pruned. Depends on: policy::mapping_replaces_the_expected_set. | RFC 9618 §5.4 (b)(3) (read) | `policy::inhibited_mapping_deletes_the_node_and_prunes` |
| [open] | Step 6.1.4 (h): for a non-self-issued certificate explicit_policy, policy_mapping and inhibit_anyPolicy are each decremented unless already zero. Depends on: names::self_issued_is_decided_by_dn_match, inputs::state_variables_are_initialised_from_the_inputs. | RFC 5280 §6.1.4 (h) (read) | `policy::counters_decrement_for_non_self_issued_certificates` |
| [open] | Step 6.1.4 (i): requireExplicitPolicy lower than explicit_policy replaces it and inhibitPolicyMapping lower than policy_mapping replaces it; counters never increase. Depends on: reader::policy_constraints_decoded, policy::counters_decrement_for_non_self_issued_certificates. | RFC 5280 §6.1.4 (i) (read) | `policy::policy_constraints_lower_the_counters` |
| [open] | Step 6.1.4 (j): inhibitAnyPolicy lower than inhibit_anyPolicy replaces it. Depends on: reader::inhibit_any_policy_decoded, policy::counters_decrement_for_non_self_issued_certificates. | RFC 5280 §6.1.4 (j) (read) | `policy::inhibit_any_policy_lowers_the_counter` |
| [open] | Wrap-up 6.1.5 (a) and (b): explicit_policy is decremented unless zero, then set to zero when the target's policyConstraints has requireExplicitPolicy 0. Depends on: policy::policy_constraints_lower_the_counters. | RFC 5280 §6.1.5 (a), (b) (read) | `policy::wrap_up_adjusts_explicit_policy` |
| [open] | Wrap-up 6.1.5 (g)(1) to (g)(4): valid_policy_node_set is empty for a NULL graph, else the non-anyPolicy nodes whose only parent is an anyPolicy node plus the depth-n anyPolicy node; authority_constrained_policy_set takes their policies. Depends on: policy::explicit_policy_requires_a_non_null_graph. | RFC 9618 §5.5 (g)(1) to (g)(4) (read) | `policy::authority_constrained_set_is_computed_from_the_graph` |
| [open] | Wrap-up 6.1.5 (g)(5) and (g)(6): user_constrained_policy_set starts as the authority set, is intersected with a user-initial-policy-set that is not any-policy, and gains each user policy absent from it, with the anyPolicy qualifiers, when anyPolicy is in the authority set. Depends on: policy::authority_constrained_set_is_computed_from_the_graph, inputs::initial_policy_inputs. | RFC 9618 §5.5 (g)(5), (g)(6) (read) | `policy::user_constrained_set_intersects_the_user_initial_set` |
| [open] | Policy outcome: the path succeeds when explicit_policy is above zero or user_constrained_policy_set is not empty. Depends on: policy::user_constrained_set_intersects_the_user_initial_set, policy::wrap_up_adjusts_explicit_policy. | RFC 9618 §5.5 ¶6 (read, replaces RFC 5280 §6.1.5 last paragraph) | `policy::outcome_needs_explicit_policy_or_a_non_empty_set` |
| [open] | Qualifiers are kept as raw octets and returned only when the caller asks (qualifier collection from the node, ancestors and descendants is skipped otherwise); the valid_policy_tree output is deprecated and not built. Depends on: policy::authority_constrained_set_is_computed_from_the_graph. | RFC 9618 §5.2 (2), §5.5 (g)(4)(ii), §5.6 (read) | `policy::qualifiers_are_collected_only_on_request` |

### M8 Critical extensions and results

RFC 5280 6.1.4 (o), 6.1.5 (f), and the typed outcome.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | The recognised extension set is declared in one place: key usage, certificate policies, subject alternative name, basic constraints, name constraints, policy constraints, extended key usage, inhibit anyPolicy, plus policy mappings, authority and subject key identifier and the revocation-skip extensions as processed or deliberately ignored non-critical ones. Built as: basicConstraints, keyUsage, extKeyUsage, subjectAltName and certificatePolicies are processed (their values must decode); policyMappings, policyConstraints, inhibitAnyPolicy, and nameConstraints in an intermediate are recognised but their processing is not built (M6, M7), so a path carrying one is refused whether critical or not; every other critical extension is unrecognised. Depends on: oids::extension_oids_match_rfc_5280. | RFC 5280 §4.2 ¶4, ¶5 (read); `docs/notes/extensions.md` | `critical::recognised_set_is_declared_once` |
| [ok] | 6.1.4 (o): an unrecognised critical extension in certificates 1 to n-1 fails the path. Depends on: critical::recognised_set_is_declared_once. | RFC 5280 §6.1.4 (o), ¶33; §4.2 ¶1; §6.1 ¶2 (read) | `critical::unrecognised_critical_extension_fails_an_intermediate` |
| [ok] | 6.1.5 (f): the same for the target certificate; the failure outcome the text omits is stated by verified erratum 9259. Depends on: critical::recognised_set_is_declared_once. | RFC 5280 §6.1.5 (f) (read); RFC 5280 erratum 9259 (verified) | `critical::unrecognised_critical_extension_fails_the_target` |
| [ok] | An extension x509read reports unparsed, or one whose recognised type does not decode, fails the path when critical and is recorded when non-critical; it is never silently skipped. Built stricter than the first clause: an unparsed extension fails the path whatever its criticality (its criticality is unknown), and a recognised extension that does not decode fails whether critical or not. Depends on: reader::extension_lookup_reports_unparsed_extensions, critical::recognised_set_is_declared_once. | RFC 5280 §4.2 ¶1 (read) | `critical::undecodable_critical_extension_fails` |
| [ok] | A recognised non-critical extension that is relevant to path processing is processed, not ignored. Depends on: critical::recognised_set_is_declared_once. | RFC 5280 §4.2 ¶1; §6.1.4 (o) second sentence (read) | `critical::recognised_non_critical_extensions_are_processed` |
| [ok] | More than one instance of an extension in a certificate is refused by the reader and surfaces as a path failure. Depends on: reader::certificate_view_borrows_the_input. | RFC 5280 §4.2 ¶2 (read); x509kit documents the check | `critical::duplicate_extensions_fail_the_path` |
| [ok] | Typed error: every failure is an enum value naming the section 6 step, the path index and a fixed reason, with no payload copied from the input, implementing core::error::Error and Debug and Display that print no input. Depends on: nothing. | RFC 5280 §6.1.3 ¶27; §6.1.4 ¶33 (read: failure indication and an appropriate reason); `docs/notes/results.md` | `result::errors_name_the_step_and_index_and_carry_no_input` |
| [ok] | Success output without policy: the working public key, algorithm and parameters of the target and the path length; no policy output exists because policy processing is not built, and no partial result accompanies a failure. Depends on: sig::working_key_and_parameters_are_inherited_per_the_rule. | RFC 5280 §6.1.6 (read) | `result::success_returns_the_target_key_and_path_length` |
| [open] | Success output: the user_constrained_policy_set (with qualifiers if asked), the working public key, algorithm and parameters of the target; no partial result accompanies a failure. Depends on: policy::outcome_needs_explicit_policy_or_a_non_empty_set, sig::working_key_and_parameters_are_inherited_per_the_rule. | RFC 9618 §5.6 (read, replaces RFC 5280 §6.1.6) | `result::success_returns_policy_set_and_target_key` |
| [ok] | Failure order is deterministic: the first failing certificate index and the first failing step in the order of 6.1.3 then 6.1.4 are reported, so a corpus run is reproducible. Depends on: result::errors_name_the_step_and_index_and_carry_no_input. | RFC 5280 §6.1.3 ¶27, ¶28; §6.1.4 ¶33, ¶34 (read) | `result::first_failure_is_reported_in_step_order` |
| [open] | The entry point wires the steps in the figure 2 order: initialization, then for each certificate basic processing and, except for the last, preparation, then wrap-up. Depends on: result::first_failure_is_reported_in_step_order, policy::outcome_needs_explicit_policy_or_a_non_empty_set, nameconstraints::excluded_overrides_permitted, basic::path_length_is_checked_decremented_and_lowered, revocation::caller_status_is_consulted_per_certificate, critical::unrecognised_critical_extension_fails_the_target, sig::working_key_and_parameters_are_inherited_per_the_rule, validity::period_is_inclusive_at_both_ends. | RFC 5280 §6.1 ¶16, ¶17 (read) | `result::steps_run_in_the_figure_2_order` |

### M9 Hostname verification

RFC 9525 section 6 against a leaf's subjectAltName. Independent of path validation; the caller composes both.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Reference identifiers are built by the caller and are inputs: a DNS-ID or an IP-ID (SRV-ID and URI-ID are a later row), and the presented identifiers are only those of the certificate's subjectAltName. Depends on: reader::general_names_decoded. | RFC 9525 §6.1.1 ¶1, ¶7, ¶8 (read); §6.2 ¶3 (read) | `hostname::reference_identifiers_are_caller_inputs` |
| [open] | The subject Common Name and other subject RDNs are never used to identify a service, even when the certificate has no subjectAltName. Depends on: hostname::reference_identifiers_are_caller_inputs. | RFC 9525 §2 ¶9, ¶10 (read) | `hostname::subject_common_name_is_never_a_fallback` |
| [open] | DNS-ID match: the labels are compared in order with a case-insensitive ASCII comparison; a reference identifier containing a U-label is refused (the caller converts to A-labels), and A-labels compare as case-insensitive ASCII. Depends on: hostname::reference_identifiers_are_caller_inputs. | RFC 9525 §6.3 ¶2, ¶3 (read) | `hostname::dns_id_matches_label_by_label_case_insensitively` |
| [open] | Wildcard presented identifier: matches only when there is one wildcard and it is the complete left-most label, and it matches exactly one label of the reference; a presented identifier that does not meet this is invalid and ignored, not an error. Depends on: hostname::dns_id_matches_label_by_label_case_insensitively. | RFC 9525 §6.3 ¶4 to ¶7 (read) | `hostname::wildcard_is_left_most_whole_label_and_one_label` |
| [open] | IP-ID match: the reference address octets are equal to an iPAddress SAN entry octet for octet, with no network matching; a DNS name is never matched against an iPAddress entry. Depends on: names::ip_address_equality_and_cidr_containment, hostname::reference_identifiers_are_caller_inputs. | RFC 9525 §6.2 ¶3; §6.4 ¶1 (read) | `hostname::ip_id_is_an_octet_for_octet_match_with_san_ipaddress` |
| [open] | Outcome: a match returns the matched reference identifier, and no match returns a typed mismatch error; no code disables the check by default. Depends on: hostname::wildcard_is_left_most_whole_label_and_one_label, hostname::ip_id_is_an_octet_for_octet_match_with_san_ipaddress, result::errors_name_the_step_and_index_and_carry_no_input. | RFC 9525 §6.6 ¶1, ¶3 (read) | `hostname::outcome_is_the_matched_reference_or_a_mismatch` |
| [open] | SRV-ID and URI-ID reference identifiers, with the service type matched case-insensitively and combined only with its own domain. Depends on: hostname::outcome_is_the_matched_reference_or_a_mismatch. | RFC 9525 §6.2 ¶3, §6.5 (read); the otherName SRVName form (RFC 4985) is not read | `hostname::srv_and_uri_ids_match_with_their_service_type` |

### M10 Conformance and hardening

Corpora, sweeps, bounds. Corpora live outside the repository or as plain-text extracts with their origin recorded (as in tlskit).

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Adapter from X.509 signature algorithm identifiers and SPKI keys to tlskit::sigverify (a TLS SignatureScheme API): the mapping, the algorithms it cannot express (RSASSA-PSS parameters, P-521, EdDSA, DSA) reported as unsupported, and SHA-1 gated by an explicit caller policy. Depends on: sig::verifier_trait_has_three_outcomes, build::path_dependencies_resolve_from_a_fresh_checkout. | `docs/notes/signature-delegation.md`; RFC 5280 §6.1.3 (a)(1) (read) | `sig::tlskit_adapter_maps_x509_algorithms` |
| [open] | RFC 5280 appendix C.1 and C.2 (the self-signed CA and the end entity it signs) as a minimal path, converted once from the text and checked in as plain data; the verifier answers through the test's own RSA check or a fixed-answer stub, and the validation time is set inside the 2004 to 2005 validity. Depends on: result::steps_run_in_the_figure_2_order. | RFC 5280 §Appendix C ¶1 to ¶3, C.1 ¶1, ¶2 (read; hex dumps not read); `docs/notes/conformance.md` | `conformance::rfc5280_appendix_c_minimal_path_validates` |
| [ok] | NIST PKITS 1.0.1 harness: the cases that need no CRL or OCSP data (selected by case id after PKITS.pdf is read) run with caller revocation stubs, each expected result mapped from the document; terms of use are public domain per the CSRC page, so the data is fetched into a cache outside the tree. Built for sections 4.1 to 4.3, 4.5 to 4.7 and 4.16 only (47 cases here with an accept-all verifier, 49 with real signatures in `extras/certpath-tlskit`; the expected results are pkix's record of PKITS.pdf, and five 4.5 cases are not run, `docs/notes/conformance.md`); the test needs `CERTPATH_PKITS_DIR` and prints a skip without it. Depends on: result::first_failure_is_reported_in_step_order. | NIST CSRC PKI testing page (web, 2026-12-04; nist_search errored: corpus index schema version 1 against 2); `docs/notes/conformance.md` | `conformance::pkits_non_revocation_cases` |
| [open] | PKITS revocation cases run through the caller revocation trait, with CRL checking supplied by the test harness as data, never by the crate. Depends on: conformance::pkits_non_revocation_cases. | NIST CSRC PKI testing page (web); RFC 5280 §6.3 (outline only); `docs/notes/conformance.md` | `conformance::pkits_revocation_cases_via_caller_status` |
| [open] | x509-limbo harness: limbo.json (C2SP, Apache-2.0) converted outside the repository into tab-separated extracts of the testcases within scope (path validation, name constraints, policy, hostname), the expected result and the validation time mapped from the schema, which is read first; out-of-scope features (CRL, EKU profiles, CABF) are listed as skipped with a count. Depends on: result::steps_run_in_the_figure_2_order, hostname::outcome_is_the_matched_reference_or_a_mismatch. | github.com/C2SP/x509-limbo README (web, 2026-12-04); `docs/notes/conformance.md` | `conformance::limbo_cases_in_scope` |
| [open] | Wycheproof carries no X.509 path vectors, so its signature files are run only through the verifier adapter for the algorithms the adapter supports, and the adapter row records which are unsupported. Depends on: sig::tlskit_adapter_maps_x509_algorithms. | `docs/notes/conformance.md`; tlskit's docs/notes/wycheproof.md (read-only) | `conformance::wycheproof_signature_files_via_the_adapter` |
| [ok] | Mutation sweep of built paths: every single-octet corruption (four masks), every truncation and one trailing octet of each certificate of the OpenSSL-built EC and RSA test paths fails closed with a typed error, no panic, and never turns a rejection into an acceptance, with a verifier that accepts only the original signatures. Depends on: chain::issuer_must_equal_the_working_issuer_name, sig::signed_octets_are_the_input_tbs_encoding. | `docs/notes/robustness.md`; `docs/notes/oracles.md` | `robustness::built_path_mutations_fail_closed` |
| [open] | Mutation sweep: every single-octet corruption and every truncation of the Appendix C path, and of a built path with name constraints and policies, fails closed with a typed error, no panic, and never turns a rejection into an acceptance. Depends on: conformance::rfc5280_appendix_c_minimal_path_validates. | `docs/notes/robustness.md` | `robustness::mutation_sweep_fails_closed` |
| [open] | Policy cost bound: a path of the maximum length with many policies, mappings and anyPolicy nodes completes within a counted node budget that grows polynomially in the input, the failure mode RFC 9618 replaces. Depends on: policy::outcome_needs_explicit_policy_or_a_non_empty_set. | RFC 9618 §3, §4 (outline), §5.2 (read); `docs/notes/robustness.md` | `robustness::policy_graph_size_is_polynomial` |
| [open] | Name constraint cost bound: constraints times names across the path is bounded by a counted budget, and a certificate with thousands of SAN entries or subtrees is refused or processed within it. Depends on: nameconstraints::excluded_overrides_permitted. | RFC 5280 §4.2.1.10 (read); `docs/notes/robustness.md` | `robustness::name_constraint_work_is_bounded` |
| [open] | Hostile names: deeply nested or very long DNs, empty and over-long labels, embedded NULs in IA5String values and non-ASCII in dNSName never panic and never match by accident. Depends on: names::dn_matches_by_rdn_count_order_and_attributes, hostname::dns_id_matches_label_by_label_case_insensitively. | RFC 5280 §4.2.1.6 ¶6 (read); `docs/notes/robustness.md` | `robustness::hostile_names_never_panic_or_match` |
| [open] | Second reader: after the path rows are built a reviewer reads section 6.1 against the code step by step and records the finding per step. Depends on: result::steps_run_in_the_figure_2_order. | RFC 5280 §6.1.1 to §6.1.5 (read); `docs/notes/path-algorithm.md` | `conformance::second_reader_review_of_section_6_1` |

## Owner decisions

Prose, not rows. The plan works to the stated default until the owner decides otherwise.

- **D1, dependencies and where the siblings live. Answered 2026-12-04 (PORTFOLIO).** The core crate depends on `x509kit`
  by the relative path `../x509kit` (which depends on `berkit` by `../berkit/crates/berkit`), the portfolio convention.
  The siblings sit beside this repository (`D:/code`, or beside a worktree), and CI checks `x509kit` and `berkit` out
  beside `certpath/` in every cargo job (`.github/workflows/ci.yml`, as x509kit's own workflow does; both are public, so
  no token). The `extras` job also checks out `tlskit`, a private repository, with the repository secret
  `SIBLINGS_TOKEN`, which the owner creates; nothing was created here. Built: `build::path_dependencies_resolve_from_a_fresh_checkout`.
- **D2, where the extension decoders live. Answered by the siblings:** `x509kit` now has typed decoders for basic
  constraints, key usage, extended key usage, subject alternative name, name constraints and certificate policies
  (structure only), so certpath writes none. Missing in `x509kit` and needed by M7: policy mappings, policy constraints
  and inhibit anyPolicy decoders (a request to its owner, in the report).
- **D3, Unicode data for the DN comparison.** RFC 5280 section 7.1 requires the RFC 4518 string preparation with the
  RFC 3454 case-folding table; RFC 3454 is OBSOLETE (RFC 7564, then RFC 8264) while RFC 4518 is current. The tables are
  Unicode data that no first-party crate holds. Default: generate them once from a named Unicode release into plain
  data (`names::stringprep_tables_have_a_recorded_origin`); until then non-ASCII attribute values are `Unsupported`.
  **Built 2026-12-04 as the default:** ASCII-only values are prepared and compared by the RFC 4518 steps (`names`); two
  non-ASCII values match only when their encodings are identical (the same input gives the same prepared string; a
  prohibited code point is not detected), and otherwise the comparison is `NameError::Unsupported`, a distinct failure
  (`Reason::NameComparisonUnsupported`), never a silent match or mismatch. The owner decides whether an ASCII-only first
  release is acceptable.
- **D4, the verifier adapter's home. Answered 2026-12-04 (PORTFOLIO and `PLAN.md`):** `certpath` defines
  `SignatureVerifier` and carries no cryptography; the `tlskit::sigverify` adapter is `extras/certpath-tlskit`, a separate
  package in this repository with its own empty `[workspace]` table, depending on `certpath`, `tlskit` and `x509kit` by
  path. The core crate is free of tlskit. Still the owner's: whether `sigverify` should grow an OID entry point, and
  whether RSASSA-PSS parameters should be mapped (today PSS, Ed25519, P-521 and DSA are `Unsupported`).
- **D5, version 1 and 2 intermediates.** RFC 5280 section 6.1.4 (k) lets an implementation reject them or verify
  CA-ness out of band. Default: reject. Built: `Inputs::accept_v1_v2_intermediates` accepts them all, the caller vouching
  out of band; a per-certificate list is not built.
- **D6, policy output.** The RFC 9618 graph and `user_constrained_policy_set` only. The RFC 5280 valid_policy_tree is
  deprecated by RFC 9618 section 5.6 and not built.
- **D7, revocation.** Inputs only (M4). RFC 10007 (key usage of a CRL issuer) concerns CRL validation, section 6.3,
  which is not built; it applies to whatever supplies the caller's revocation data.
- **D8, hostname verification in this crate.** Default: a `hostname` module here (RFC 9525 section 6), which depends
  only on the certificate reader. It could be its own crate; nothing in it needs path validation.
- **D9, IDNA.** The crate converts no U-label. Names in certificates are A-labels (RFC 9549 section 2.3) and the caller
  supplies reference identifiers as A-labels. RFC 6818 and RFC 9549 both amend section 7.3; their interaction was read
  only in RFC 9549 (RFC 6818 section 5 not read).
- **D10, corpus terms.** PKITS: the CSRC page states the test material is public domain (a US Government work);
  x509-limbo: Apache-2.0. Default, as in `tlskit` and `pkix`: data stays outside the tree, with plain-text extracts
  committed only where the terms are read and recorded.
- **D11, publication.** `publish = false` stays until the name is decided (PORTFOLIO records it free on crates.io on
  2026-12-04). A remote `origin` is configured (observed 2026-12-04); this work pushed nothing and filed no issue.
- **D12, extensions whose processing is not built (new).** Policy mappings, policy constraints, inhibit anyPolicy and name
  constraints in an intermediate fail the path whether critical or not (`Reason::UnsupportedExtension`), and
  `initial_explicit_policy` is refused: accepting them unprocessed would silently drop the checks they carry. OpenSSL accepts
  such chains (`docs/notes/oracles.md`); the difference closes when M6 and M7 are built. The owner may prefer to accept
  non-critical ones; the code makes that a one-line change in `critical::classify`.
- **D13, PKITS provenance (new).** The case table `tests/data/pkits_cases.tsv` is pkix's record of PKITS.pdf (read there on
  2026-11-13), not a reading of the document here: the `nist_*` tools do not hold it. Five section 4.5 cases are not run
  (`tests/support/pkits.rs::PATH_UNVERIFIED`) because the recorded path does not validate with real signatures; someone
  must read the PKITS text for 4.5.4 to 4.5.8.

## Follow-ups

- Read each anchor's text through `primarysource` when its row starts and move it from outline-only to read in
  `docs/sources.md`.
- Unread and needed: RFC 5280 sections 4.1.1 to 4.1.2.4, 4.2.1.4, 4.2.1.3 after ¶11, appendix A and B; RFC 4518
  sections 2 and 3; RFC 3986; RFC 9598 section 3; RFC 5914 and RFC 5937; RFC 9608 sections 3 and 5 (OIDs).
- `projecthub sync` is not run: no issues exist; a remote is configured but nothing was pushed.
