# Mutants run against the conformance matrix tests

2026-12-05. One mutant at a time, each with a 120 second cap, the file restored from a saved copy after every run (the script
is outside the repository). `cargo test --jobs 2`, `CERTPATH_PKITS_DIR=D:/temp/pkits`. Results are of the test named.

| # | File | Mutant | Result |
|---|---|---|---|
| 1 | src/revocation.rs | `no_rev_avail_misused`: the CA clause (`NoRevAvailInCa`) removed | killed by `compliance::no_rev_avail_in_a_ca_or_beside_revocation_pointers_is_invalid` |
| 2 | src/revocation.rs | the pointer clause (`NoRevAvailWithRevocationInfo`) removed | killed by the same test |
| 3 | src/revocation.rs | the undecodable-extension clause (`MalformedExtension`) removed | killed by the same test |
| 4 | src/revocation.rs | the DER NULL requirement dropped from the misuse check | killed by `revocation::norevavail_and_ocsp_nocheck_skip_the_status_check` (a noRevAvail with another value must still be checked as usual) |
| 5 | src/result.rs | `validate` no longer calls the misuse check | killed by the compliance test |
| 6 | src/result.rs | the failure reported at `Step::Extensions` instead of `Step::Revocation` | killed by the compliance test |
| 7 | src/crl.rs | `cmp_number` compares the bytes only, not the length first | killed by `crl::crl_numbers_of_twenty_octets_are_compared_as_integers` |
| 8 | src/crl.rs | `cmp_number` compares the length only | killed by the same test |
| 9 | tests/compliance_sync.rs | an open row that names a live test is no longer reported | killed by `compliance_sync::the_checker_reports_what_it_should` |
| 10 | tests/compliance_sync.rs | an `ok` row without a test is no longer reported | killed by the same test |
| 11 | tests/compliance_sync.rs | a deviation without a recorded decision is no longer reported | killed by the same test |
| 12 | tests/compliance_sync.rs | `test_state` never sees `#[ignore]` | killed by `compliance_sync::the_state_lookup_reads_the_attributes_of_the_named_function` and `every_named_test_exists_and_every_ok_row_names_a_live_one` |
| 13 | tests/compliance_sync.rs | the README counts compare `na` where they mean `ok` | killed by `compliance_sync::the_readme_counts_are_the_counts_of_the_tables` |

Tests that cannot be mutated here: `compliance::serial_numbers_up_to_twenty_octets_are_handled_and_odd_ones_gracefully`,
`unique_identifiers_are_parsed_and_have_no_effect`, `extensions_are_refused_in_a_version_1_or_2_certificate`,
`an_empty_issuer_does_not_chain_to_a_named_anchor`, `oids_at_the_appendix_b_limits_are_handled`,
`crl::a_version_1_complete_crl_is_processed` and `crl::a_crl_whose_two_signature_algorithms_differ_is_not_used` pin what the
reader (x509kit, berkit) does with a field, and the sibling trees `D:/code/x509kit` and `D:/code/berkit` are other agents' trees. Each carries a
positive control beside its refusal (the same certificate or CRL built correctly is accepted, or cleared), so a reader that
began to refuse everything, or to accept everything, fails the test; an input-side check (the certificate or CRL built with
the field corrected) was run for the two CRL tests and for the version 1 extension test.
