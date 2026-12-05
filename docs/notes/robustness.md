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
