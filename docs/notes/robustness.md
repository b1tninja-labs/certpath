# Robustness plan

Model: `tlskit`'s `tests/robustness.rs` and `noleak.rs` (read-only). Built so far: the mutation sweep of the OpenSSL-built paths and the mutation checks of the tests (below); the other items are the rows' intentions.

- **Mutation sweep.** Every single-octet corruption and every truncation of a fixed set of valid paths (RFC 5280
  appendix C, a constructed path with name constraints and policies) returns a typed error or the same success; never a
  panic, never an acceptance of what was rejected before, in bounded time.
- **Bounds.** Maximum path length, maximum extensions per certificate, maximum SAN and subtree counts, maximum policy
  graph nodes (a counted budget, polynomial in the input). RFC 9618 motivates the last: the tree algorithm took
  exponential space.
- **Hostile names.** Deep or very long DNs, over-long labels, embedded NULs in IA5String values (a classic hostname bug),
  non-ASCII octets in dNSName, IPv4 and IPv6 forms with the wrong length.
- **No leaks.** Error payloads are fixed (`results.md`); a test formats every error with `Debug` and `Display` and checks
  none contains a byte of the input certificate.
- **Alloc failure** is out of scope (the `alloc` crate aborts); the bounds make allocation sizes predictable.

## Built 2026-12-04

`tests/robustness.rs::built_path_mutations_fail_closed`: for the EC path (root, CA, leaf) and the RSA path (root, leaf) of
`tests/data/chains`, every single-octet corruption (XOR with 0x01, 0x80, 0xff and 0x55 at every position), every
truncation and one trailing octet of each certificate is validated under `catch_unwind` with a verifier that accepts only
the original (signed octets, signature, signer key) triples. Every case returns an error; none panics and none is
accepted (about 10 000 cases). Appendix C is not in the sweep (the row stays open).

## Mutation checks of the tests

Method: one mutant at a time in `src/`, own `CARGO_TARGET_DIR` (`D:/temp/cp-mut`), 120 s cap, `cargo test --no-fail-fast`,
source restored after each. A mutant counts as killed when a named test fails. The table is the run of 2026-12-04
(41 mutants); the script is not kept in the repository.

| # | File | Mutation | Killed by (first named) |
|---|---|---|---|
| 0 | `src/validity.rs` | start inclusive | `period_is_inclusive_at_both_ends` |
| 1 | `src/validity.rs` | end inclusive | `period_is_inclusive_at_both_ends` |
| 2 | `src/result.rs` | rejected accepted | `anchor_from_four_values` |
| 3 | `src/result.rs` | signed octets | `anchor_from_four_values` |
| 4 | `src/result.rs` | unknown ignored | `caller_status_is_consulted_per_certificate` |
| 5 | `src/sig.rs` | params kept on alg change | `working_key_and_parameters_are_inherited_per_the_rule` |
| 6 | `src/sig.rs` | null params | `working_key_and_parameters_are_inherited_per_the_rule` |
| 7 | `src/sig.rs` | params from subject | `working_key_and_parameters_are_inherited_per_the_rule` |
| 8 | `src/names.rs` | no case fold | `ascii_attribute_values_are_prepared` |
| 9 | `src/names.rs` | inner space | `ascii_attribute_values_are_prepared` |
| 10 | `src/names.rs` | tab map | `ascii_attribute_values_are_prepared` |
| 11 | `src/names.rs` | within count | `dn_within_subtree_ignores_trailing_rdns` |
| 12 | `src/names.rs` | rdn attr count | `dn_matches_by_rdn_count_order_and_attributes` |
| 13 | `src/names.rs` | dc case | `domain_component_compares_case_insensitively` |
| 14 | `src/names.rs` | attr type ignored | `dn_matches_by_rdn_count_order_and_attributes` |
| 15 | `src/basic.rs` | pathlen zero ok | `path_length_is_checked_decremented_and_lowered` |
| 16 | `src/basic.rs` | selfissued counted | `path_length_is_checked_decremented_and_lowered` |
| 17 | `src/basic.rs` | lowering | `path_length_is_checked_decremented_and_lowered` |
| 18 | `src/basic.rs` | keycertsign inverted | `anchor_certificate_constraints_are_not_applied_by_default` |
| 19 | `src/basic.rs` | ca not required | `intermediate_must_assert_ca` |
| 20 | `src/basic.rs` | v1 flag | `intermediate_must_assert_ca` |
| 21 | `src/critical.rs` | critical ignored | `unrecognised_critical_extension_fails_an_intermediate` |
| 22 | `src/critical.rs` | notbuilt ignored | `recognised_non_critical_extensions_are_processed` |
| 23 | `src/critical.rs` | unparsed ignored | `undecodable_critical_extension_fails` |
| 24 | `src/critical.rs` | nc position | `recognised_non_critical_extensions_are_processed` |
| 25 | `src/critical.rs` | decode skipped | `recognised_non_critical_extensions_are_processed` |
| 26 | `src/result.rs` | duplicates | `path_is_ordered_unique_and_bounded` |
| 27 | `src/result.rs` | max path | `path_is_ordered_unique_and_bounded` |
| 28 | `src/result.rs` | working issuer not updated | `anchor_certificate_constraints_are_not_applied_by_default` |
| 29 | `src/result.rs` | key handoff intermediates | `anchor_from_four_values` |
| 30 | `src/result.rs` | issuer check | `anchor_from_a_certificate_uses_subject_and_key_only` |
| 31 | `src/result.rs` | unsigned | `unsigned_algorithm_is_rejected` |
| 32 | `src/result.rs` | explicit policy | `path_is_ordered_unique_and_bounded` |
| 33 | `src/anchor.rs` | anchor name issuer | `anchor_certificate_constraints_are_not_applied_by_default` |
| 34 | `src/usage.rs` | ku purpose | `purpose_check_is_opt_in_and_both_extensions_apply` |
| 35 | `src/usage.rs` | eku purpose | `purpose_check_is_opt_in_and_both_extensions_apply` |
| 36 | `src/usage.rs` | any eku | `purpose_check_is_opt_in_and_both_extensions_apply` |
| 37 | `src/reader.rs` | lookup unparsed | `extension_lookup_reports_unparsed_extensions` |
| 38 | `src/reader.rs` | unused bits | `built_path_mutations_fail_closed` |
| 39 | `src/result.rs` | revoked ignored | `caller_status_is_consulted_per_certificate` |

All 40 are killed. A first run showed mutant 12 (the RDN attribute count check) was killed by nothing but the matrix check, so `names::dn_matches_by_rdn_count_order_and_attributes` gained the reverse-direction case; mutant 36 had a pattern the formatter had moved and was re-run. The PKITS test was checked on its own, with the corpus present, against five of these mutants (the CA check, the path length check, case folding, the `notAfter` comparison and the critical extension check): each fails it. The adapter (`extras/certpath-tlskit/src/lib.rs`) was checked with four mutants (a rejection answered as accepted, the P-256 scheme swapped for the P-384 one, TLS 1.3 rules, an unsupported key type answered as rejected): each fails a test in `tests/real.rs`.

## Policy rows (M7), 2026-12-04

Built: `robustness::policy_graph_size_is_polynomial` (the RFC 9618 3.2 shape over 32 certificates stays at 2 nodes per depth,
edges and work are bounded by `n * k * k` for `k` policies and `k * k` mappings per certificate, a path of 30 certificates with
200 policies and 40 000 mappings each fails closed with `PolicyGraphTooLarge` under the default limits, and each of the three
limits fails alone) and `robustness::policy_paths_never_panic_and_stay_bounded` (every single-octet corruption with four
masks and every truncation of each certificate of a three-certificate path with certificatePolicies, a CPS qualifier,
policyMappings, policyConstraints and inhibitAnyPolicy, run through `validate` with an accept-everything verifier so that
the policy code is reached, under `catch_unwind`: about 6 000 cases, no panic). An accept-everything verifier cannot tell an
acceptance of a corruption from a legitimate one, so this sweep asserts no panic only.

Mutation checks of `src/policy.rs`: method as above (one mutant at a time, `CARGO_TARGET_DIR` outside the tree, a cap of 170 s
per run because the machine was loaded by other builds, `cargo test --no-fail-fast --test policy --test reader --test
result`; the three limit mutants also ran `robustness policy_graph`). 47 mutants, source restored after each, the script is
not kept in the repository. First run: 43 killed, **4 survived**; the tests were strengthened and the four re-run, all killed.

| Mutant | First run | What killed it, or what was added |
|---|---|---|
| (d)(2) allowed for the target as well (`!last` dropped); `inhibit_anyPolicy > 0` weakened; self-issued ignored for the target | killed | `any_policy_expands_when_not_inhibited` |
| (d)(1)(ii) anyPolicy parent dropped; (d)(1)(i) first parent only | killed | `unmatched_policy_hangs_off_any_policy`, `exact_match_creates_one_child_with_all_parents` |
| (d)(2) does not skip an OID that has a node | **survived** | added to `any_policy_expands_when_not_inhibited`: p3 asserted beside anyPolicy yields one p3 node with its own qualifiers |
| prune: parent remap dropped; stops after the first level | killed | `childless_nodes_are_pruned_to_a_fixed_point` |
| (e) a missing extension does not null the graph; (f) check removed | killed | `missing_extension_nulls_the_graph`, `explicit_policy_requires_a_non_null_graph` |
| (a) the issuer or the subject side of the anyPolicy check dropped | killed | `mapping_to_or_from_any_policy_fails` |
| (b)(1) union instead of replace; (b)(2) dropped or qualifiers zero; (b)(3) no delete or no prune | killed | `mapping_replaces_the_expected_set`, `mapping_creates_a_node_under_any_policy`, `inhibited_mapping_deletes_the_node_and_prunes` |
| (b) applies from `policy_mapping > 1` instead of `> 0` | **survived** | added to `inhibited_mapping_deletes_the_node_and_prunes`: a mapping processed at `policy_mapping` 1 |
| (h) self-issued ignored; no floor at zero; (i) and (j) raise instead of lower | killed | `counters_decrement_for_non_self_issued_certificates`, `policy_constraints_lower_the_counters`, `inhibit_any_policy_lowers_the_counter` |
| 6.1.5 (a) and (b) dropped | killed | `wrap_up_adjusts_explicit_policy` |
| (g) sole-any-parent rule dropped; depth-n anyPolicy at any depth; user-set filter dropped; (6)(ii) dropped | killed | `authority_constrained_set_is_computed_from_the_graph`, `user_constrained_set_intersects_the_user_initial_set` |
| outcome `&&` to `||`; indicator inverted | killed | `outcome_needs_explicit_policy_or_a_non_empty_set`, `wrap_up_adjusts_explicit_policy` |
| duplicate check; critical qualifier check; user input check | killed | `duplicate_policy_in_one_extension_fails`, `critical_policies_must_be_interpretable`, `user_constrained_set_intersects_the_user_initial_set` |
| qualifier collection without ancestors | **survived** | added to `qualifiers_are_collected_only_on_request`: p5 under an anyPolicy chain inherits the ancestor's qualifier |
| qualifier collection without descendants | killed | `qualifiers_are_collected_only_on_request` |
| counters initial value 1 instead of 0, n instead of n+1 | killed | `counters_are_initialised_from_the_inputs` |
| AP-Q dropped from (d)(2) children | killed | `any_policy_expands_when_not_inhibited` |
| node, edge and work limits each dropped | killed | `policy_graph_size_is_polynomial` |
| OID encoder: first arc bound, second arc bound, continuation bit | killed | `policy_oid_encodes_per_x690` |
| `finish` before the target; user set accepts anyPolicy | killed | `wrap_up_adjusts_explicit_policy`, `user_constrained_set_intersects_the_user_initial_set` |
| more than n calls to `process` accepted | **survived** | added to `wrap_up_adjusts_explicit_policy`: the n+1st call is `PolicyStepOrder` |

Not mutation-checked: the wiring in `result.rs` beyond `validate_runs_the_policy_steps` and the PKITS and OpenSSL rows, which
need external data (PKITS) or a reference peer; `critical::classify` is covered by `recognised_set_is_declared_once`.

