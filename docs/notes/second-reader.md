# Second reader: RFC 5280 section 6.1 against the code, step by step

Written 2026-12-05. The `ROADMAP.md` row "Second reader" waited for the path rows to be built (M1 to M8 and the
conformance rows of M10 are `[ok]`; the one open row that remains is B4, which is revocation fetching and is outside
the path algorithm). This is the review it asked for: section 6.1 read again from the text, in the order of its
paragraphs, against `src/result.rs` (the loop), `src/inputs.rs` (6.1.1, 6.1.2), `src/sig.rs`, `src/validity.rs`,
`src/chain.rs`, `src/basic.rs`, `src/critical.rs`, `src/name_constraints.rs` and `src/policy.rs`, with the map
`docs/compliance/rfc5280.tsv` gives (the `STEP` rows).

## What was read

Through `rfc_read` on 2026-12-05: RFC 5280 6.1 paragraphs 1 to 18, 6.1.1, 6.1.2, 6.1.3 paragraphs 1 to 30, 6.1.4, 6.1.5; the
errata of 6.1 (5938, 9259, both verified, both about wording and the missing failure outcome of 6.1.5 (f)); 6.1.3 (d) to (f),
6.1.4 (a), (b), 6.1.5 (a), (b), (g) as RFC 9618 replaces them (the valid_policy_graph; `docs/notes/policy.md` holds that
comparison and is not repeated). RFC 5280 is current; `rfc_info` lists RFC 9618, 9608, 6818, 9549, 9925, 9598, 10007, 8398
and 8399 as updating it, none of which changes the steps below beyond what the table says.

## The table

One row per lettered step of 6.1.1 to 6.1.5 (the policy steps are one row each). `Finding` starts with a word:

- `agrees`: the code does what the step says, nothing more.
- `stricter`: the code refuses something the step would let through, on purpose (fail closed, `AGENTS.md` invariant 5).
- `choice`: the text leaves room and certpath picked one way.
- `reported as`: a difference in how a failure is named, not in what is accepted.

`tests/conformance.rs::second_reader_review_of_section_6_1` checks this table: every step of the RFC is a row, every row
has a finding word, a `where` and at least one test, and every named test exists and is live. A test that is named for a
step is the evidence that the step regresses visibly; the mutation records are in `docs/notes/audit.md` and the
`mutations-*.md` files.

| Step | The text | Where | Finding | Test |
|---|---|---|---|---|
| `6.1.1(a)` | a prospective path of length n | `result::validate`, `Inputs::max_path_len` | agrees; a path of zero, one longer than `max_path_len` (default 32) or with a repeated certificate (6.1 paragraph 12) is refused before any step: stricter than the text on the length bound, which is an input | `inputs::path_is_ordered_unique_and_bounded` |
| `6.1.1(b)` | the current date and time | `Inputs::time` | agrees; no clock is read anywhere | `inputs::time_is_an_input_and_no_clock_is_read` |
| `6.1.1(c)` | user-initial-policy-set, with any-policy | `Inputs::policy` | agrees; the set may not hold `anyPolicy` or a non-OID (`Reason::InvalidPolicyInput`) | `inputs::initial_policy_inputs` |
| `6.1.1(d)` | trust anchor information: name, algorithm, key, optional parameters, possibly as a certificate | `TrustAnchor`, `trust_anchor_info` | agrees; an anchor taken from a certificate uses its subject and key only (6.1.1 (d) paragraph 10), and a TrustAnchorInfo gives the same two | `anchor::anchor_from_a_certificate_uses_subject_and_key_only` |
| `6.1.1(e)` | initial-policy-mapping-inhibit | `PolicyInputs` | agrees | `inputs::initial_policy_inputs` |
| `6.1.1(f)` | initial-explicit-policy | `PolicyInputs` | agrees | `inputs::initial_policy_inputs` |
| `6.1.1(g)` | initial-any-policy-inhibit | `PolicyInputs` | agrees | `inputs::initial_policy_inputs` |
| `6.1.1(h)` | initial-permitted-subtrees per name type, possibly the empty set | `NameInputs`, `permit_no_names_of` | agrees | `inputs::initial_subtree_inputs` |
| `6.1.1(i)` | initial-excluded-subtrees per name type | `NameInputs` | agrees | `initial_inputs::initial_subtrees_meet_the_certificate_constraints` |
| `6.1.2(a)` | valid_policy_tree, one anyPolicy node at depth zero | `policy::PolicyState` (RFC 9618 graph) | agrees | `policy::graph_starts_with_a_single_any_policy_node` |
| `6.1.2(b)` | permitted_subtrees := initial-permitted-subtrees | `PathState::initialise` | agrees | `inputs::state_variables_are_initialised_from_the_inputs` |
| `6.1.2(c)` | excluded_subtrees := initial-excluded-subtrees | `PathState::initialise` | agrees | `inputs::state_variables_are_initialised_from_the_inputs` |
| `6.1.2(d)` | explicit_policy is 0 or n+1 | `PolicyState::new` | agrees | `policy::counters_are_initialised_from_the_inputs` |
| `6.1.2(e)` | inhibit_anyPolicy is 0 or n+1 | `PolicyState::new` | agrees | `policy::counters_are_initialised_from_the_inputs` |
| `6.1.2(f)` | policy_mapping is 0 or n+1 | `PolicyState::new` | agrees | `policy::counters_are_initialised_from_the_inputs` |
| `6.1.2(g)` | working_public_key_algorithm from the anchor | `WorkingKey::from_spki` | agrees | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.2(h)` | working_public_key from the anchor | `WorkingKey::from_spki` | agrees | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.2(i)` | working_public_key_parameters from the anchor, null when absent or an explicit NULL | `WorkingKey::from_spki`, `non_null` | agrees | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.2(j)` | working_issuer_name := the anchor's name | `PathState::initialise` | agrees | `inputs::state_variables_are_initialised_from_the_inputs` |
| `6.1.2(k)` | max_path_length := n | `PathState::initialise` | agrees; lowered by an anchor's constraint only when the caller opts in (RFC 5937 3.2) or the anchor is a TrustAnchorInfo with `pathLenConstraint` (RFC 5914 2.5) | `inputs::state_variables_are_initialised_from_the_inputs` |
| `6.1.3(a)(1)` | the signature verifies under the working key, algorithm and parameters | `result::signature_step`, the caller's `SignatureVerifier` | agrees; the verifier is given the exact `tbsCertificate` octets, never a re-encoding; `id-alg-unsigned` is never valid (RFC 9925) and an unsupported algorithm fails the path, distinctly from a rejected signature | `sig::signed_octets_are_the_input_tbs_encoding` |
| `6.1.3(a)(2)` | the validity period includes the current time | `validity::check` | agrees; both ends inclusive (4.1.2.5 paragraph 3) | `validity::period_is_inclusive_at_both_ends` |
| `6.1.3(a)(3)` | not revoked at the current time, by CRL, status information or out of band | `RevocationStatus`, `revocation::skips_status_check`, `crl::CrlChecker` | agrees; the answer is the caller's, "unknown" fails the path as its own reason, and RFC 9608 4 skips the step for noRevAvail and ocsp-nocheck | `revocation::caller_status_is_consulted_per_certificate` |
| `6.1.3(a)(4)` | the issuer name is the working_issuer_name | `chain::issuer_is_working_name_with` (RFC 5280 7.1 matching) | agrees; a name the comparison cannot prepare (a TeletexString without a mapping) fails closed rather than falling back to bytes | `chain::issuer_must_equal_the_working_issuer_name` |
| `6.1.3(b)` | permitted subtrees for the subject and each subjectAltName entry, skipped for a self-issued certificate that is not the last | `NameConstraintState::check`, skipped in `result::validate` | agrees; an empty subject DN is not tested against directoryName subtrees (4.2.1.10 paragraph 10 speaks of a non-empty subject), the emailAddress attributes are tested as rfc822Names when there is no subjectAltName (4.2.1.10 paragraph 9); a constrained name form that is not processed (`otherName`, `x400Address`, `registeredID`, `ediPartyName`) fails the path | `nameconstraints::self_issued_certificates_are_skipped_except_the_target` |
| `6.1.3(c)` | excluded subtrees, same skip | `NameConstraintState::check` | agrees; excluded overrides permitted | `nameconstraints::excluded_overrides_permitted` |
| `6.1.3(d)` | policy information of the certificate into the graph, when present and the graph is not null | `PolicyState::process_basic` | agrees as RFC 9618 5.3 restates it; `anyPolicy` expansion only when not inhibited or for a self-issued certificate before the last | `policy::exact_match_creates_one_child_with_all_parents` |
| `6.1.3(e)` | no certificatePolicies extension: the graph becomes null | `PolicyState::process_basic` | agrees | `policy::missing_extension_nulls_the_graph` |
| `6.1.3(f)` | explicit_policy above zero or a non-null graph | `PolicyState::process_basic` | agrees; the failure is `Reason::PolicyRequired` | `policy::explicit_policy_requires_a_non_null_graph` |
| `6.1.4(a)` | `anyPolicy` is not an issuerDomainPolicy or subjectDomainPolicy | `PolicyState::prepare_counters` | agrees; the path fails | `policy::mapping_to_or_from_any_policy_fails` |
| `6.1.4(b)` | policy mappings applied or, when inhibited, deleted | `PolicyState::prepare_counters` | agrees as RFC 9618 5.4 restates it | `policy::mapping_replaces_the_expected_set` |
| `6.1.4(c)` | working_issuer_name := the subject | `result::validate` (`issuer_name = cert.subject()`) | agrees; this is the subject as encoded, compared by 7.1 in the next iteration | `result::steps_run_in_the_figure_2_order` |
| `6.1.4(d)` | working_public_key := the subject's key | `WorkingKey::handoff` | agrees | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.4(e)` | parameters taken when non-null; otherwise inherited when the algorithm is the same, else null | `WorkingKey::handoff` | agrees; an explicit NULL counts as null | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.4(f)` | working_public_key_algorithm := the subject's | `WorkingKey::handoff` | agrees | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.4(g)` | name constraints folded into the subtrees, for a self-issued certificate too | `NameConstraintState::apply` | agrees; the certificate's own constraints do not apply to itself (the check runs before the fold); a minimum other than zero or any maximum fails the path (4.2.1.10 paragraph 4 allows reject) | `nameconstraints::validate_applies_constraints_to_later_certificates_only` |
| `6.1.4(h)` | the three counters decrement for a certificate that is not self-issued | `PolicyState::prepare_counters` | agrees | `policy::counters_decrement_for_non_self_issued_certificates` |
| `6.1.4(i)` | policyConstraints lower explicit_policy and policy_mapping | `PolicyState::prepare_counters` | agrees | `policy::policy_constraints_lower_the_counters` |
| `6.1.4(j)` | inhibitAnyPolicy lowers inhibit_anyPolicy | `PolicyState::prepare_counters` | agrees | `policy::inhibit_any_policy_lowers_the_counter` |
| `6.1.4(k)` | a version 3 certificate has basicConstraints with cA TRUE; version 1 and 2 need out-of-band proof or are rejected | `basic::intermediate_must_assert_ca` | choice; version 1 and 2 intermediates are rejected unless the caller vouches for them (`Inputs::accept_v1_v2_intermediates`), which the text allows | `basic::intermediate_must_assert_ca` |
| `6.1.4(l)` | for a certificate that is not self-issued, max_path_length is above zero and is decremented | `basic::path_length_step` | agrees | `basic::path_length_is_checked_decremented_and_lowered` |
| `6.1.4(m)` | a smaller pathLenConstraint replaces max_path_length (self-issued certificates too) | `basic::path_length_step` | agrees | `basic::path_length_is_checked_decremented_and_lowered` |
| `6.1.4(n)` | keyCertSign is asserted when keyUsage is present | `basic::key_cert_sign_when_key_usage_present` | agrees | `basic::key_cert_sign_is_required_when_key_usage_is_present` |
| `6.1.4(o)` | recognise and process other critical extensions, process recognised non-critical ones that matter | `critical::check` | stricter; an extension x509kit could not parse (its criticality is unknown), a recognised extension that does not decode (critical or not) and an unrecognised critical one all fail the path; the recognised set is declared once in `critical::classify` | `critical::unrecognised_critical_extension_fails_an_intermediate` |
| `6.1.5(a)` | explicit_policy decrements once more | `PolicyState::finish` | agrees | `policy::wrap_up_adjusts_explicit_policy` |
| `6.1.5(b)` | a policyConstraints requireExplicitPolicy of 0 in the target sets explicit_policy to 0 | `PolicyState::finish` | agrees | `policy::wrap_up_adjusts_explicit_policy` |
| `6.1.5(c)` | working_public_key := the target's key | `WorkingKey::handoff`, `Output::working_key` | agrees; the key is returned for the caller's use | `result::success_returns_the_target_key_and_path_length` |
| `6.1.5(d)` | parameters rule as (e) of 6.1.4 | `WorkingKey::handoff` | agrees | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.5(e)` | working_public_key_algorithm := the target's | `WorkingKey::handoff` | agrees | `sig::working_key_and_parameters_are_inherited_per_the_rule` |
| `6.1.5(f)` | recognise and process other critical extensions of the target | `critical::check` (target) | agrees; the text states no failure outcome (erratum 9259), the code refuses the path, as 6.1 paragraph 2 says a client MUST reject a certificate with an unsupported critical extension | `critical::unrecognised_critical_extension_fails_the_target` |
| `6.1.5(g)` | the valid_policy_tree meets the user-initial-policy-set | `PolicyState::finish` (RFC 9618 5.5, 5.6) | agrees; the result is the authority-constrained and user-constrained policy sets, and the outcome paragraph (explicit_policy above zero or a non-null result) fails the path as `Reason::PolicyRequired` | `policy::user_constrained_set_intersects_the_user_initial_set` |

## Beyond the lettered steps

- **6.1 paragraph 3** (the algorithm "does not include checks to verify that the certificates and CRLs conform to this
  profile", and the profile RECOMMENDS against adding them): `validate` adds none by default. The opt-in
  `Inputs::strict_profile` adds them, off by default for this reason and no other (`docs/notes/profile.md`).
- **6.1 paragraphs 8 to 11** (the four conditions on a path): (a) and (b) are 6.1.3 (a)(4) and the working issuer name;
  (c) is the loop's last element; (d) is 6.1.3 (a)(2).
- **6.1 paragraph 12** (a certificate MUST NOT appear twice): refused at the inputs, by comparing the encodings
  (`Reason::DuplicateCertificate`). A certificate re-encoded differently is a different certificate to this check and is
  caught, if at all, by the issuer and key chaining.
- **6.1 paragraph 15** (self-issued): decided by the 7.1 comparison of subject and issuer (`names::self_issued_with`), once per
  certificate, and not for the last certificate, which is never treated as self-issued by (b), (c) and 6.1.3 (d) (2).
- **6.1 paragraph 13 and 6.2**: the anchor is not part of the path, its signature, validity and extensions are not
  examined, and its constraints are not applied unless the caller opts in (RFC 5937) or the anchor is a TrustAnchorInfo,
  whose controls RFC 5914 and RFC 5937 say are always enforced.

## Findings

Every step agrees with the text, or differs by a choice the text allows or by failing closed. No step accepts what the
text rejects. One difference of naming, not of outcome, is recorded here and left as it is:

1. **reported as**: when the comparison that decides whether a non-last certificate is self-issued cannot be made (a
   `TeletexString` under `TeletexMapping::Refuse`, an unpreparable value), the path fails with
   `Step::PathLength, Reason::NameComparisonUnsupported`. The comparison feeds 6.1.3 (b), (c) and 6.1.4 (h), (l) together
   and `PathLength` is the step where it was first needed when the loop was written; `Step::NameConstraints` or
   `Step::IssuerName` would be as good a name. One test pins the present name
   (`compliance::teletex_bmp_and_universal_strings_are_prepared_for_comparison`), a caller that matches
   on it would break, and the path is refused either way, so it is not changed.

Not a defect, recorded because the second reader asked: the loop evaluates (a)(1) before (a)(2) to (a)(4) and runs the
strict profile before both. Every one of them must hold, so the order cannot change what is accepted; it decides which
failure is reported when two hold, and `result::steps_run_in_the_figure_2_order` pins the order in the module
documentation of `src/result.rs` (the strict profile, when on, is first: it is not a step of 6.1).
