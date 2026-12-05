# Mutants run against path building, caIssuers fetching, indirect CRLs and the command line's search

Written 2026-12-05. One mutant at a time, each run under a 120 s cap, the file restored afterwards. The commands: `cargo test --test path_build` in the core; `cargo test --test <file>` of
`extras/certpath-fetch` for the files named; `cargo test --test cli --test golden` (and `--features fetch --test cli`) of
`extras/certpath-cli`. The harness is not in the tree: a few lines of Python that apply one textual replacement, run the
command, record the failing tests and restore the file.

Mutants that first survived were answered by a test, and the mutant run again: P4 (a loop by name alone would refuse
a key rollover), P7b (an anchor with a different key identifier eliminated), P22 and P23 (the deepest dead end), C11
(`signerInfos` not a SET), I12, I14, I17, I21, I22 (the pool and its budgets, URL spelling), K2 and K12 (the
classification by the point; the issuer being a certificate of the path), K13 to K15 (a CRL that is the CA's own for one
certificate and another issuer's for a second), L1 (the decoy's key identifier first tied with the real one's: the first
decoy ranked below the real certificate and the backtracking was not exercised).

Two mutants are **equivalent** and stay:

- **P27**, a pool node may be its own issuer candidate: the loop rule (`repeats`) refuses a certificate already in the
  chain, which includes the node itself, so the guard `k != node` is redundant. It is kept: it keeps the list of a
  certificate's issuers from naming the certificate itself (the memoised list is read by nothing else).
- **K5**, a withheld indirect CRL handed to the checker as the CA's own: the checker refuses it anyway (the CRL issuer is not
  the subject of the certificate's issuer, `crl::resolve_signer`). The withholding is defence in depth and an event; the
  test `an_indirect_crl_whose_issuer_cannot_be_found_is_withheld_and_fails_hard` asserts the withholding in
  `Fetched::refused_indirect`, and the outcome is the same with or without it.

Not mutated: the display strings of `NoPath::Exhausted` and `TooLong` in the command line (the first needs a pool past the
budget to reach, the second is the same text as before this work), the `docs` and the harness code of the tests.

## Core: `src/path_build.rs`, `tests/path_build.rs`

| # | Mutant | Result | Killed by |
|---|---|---|---|
| P1 | no backtracking after a failed candidate: the first failure ends the search | killed | `the_anchor_that_signed_is_the_one_returned_when_there_are_two_of_one_name` |
| P2 | loop detection removed | killed | `the_deepest_dead_end_is_reported_and_the_first_of_equally_deep_ones` |
| P3 | loop detection by the same certificate only (not the name and key pair) | killed | `the_same_subject_and_key_twice_is_a_loop_even_in_another_certificate` |
| P4 | loop detection by the name alone | killed | `the_same_name_with_another_key_is_a_rollover_and_not_a_loop` |
| P5 | an anchor ranked after the intermediates | killed | `an_anchor_is_tried_before_an_intermediate_of_the_same_name` |
| P6 | key identifier evidence reversed | killed | `key_identifiers_order_the_candidates_and_never_eliminate_one` |
| P7 | key identifier mismatch eliminates a candidate (pool) | killed | `key_identifiers_order_the_candidates_and_never_eliminate_one` |
| P8 | the serial of the authorityCertIssuer form ignored | killed | `the_serial_of_the_authority_cert_issuer_form_is_only_a_hint` |
| P9 | validity at the time not considered in the order | killed | `certificates_valid_at_the_time_and_cas_are_tried_before_the_others` |
| P10 | CA hint not considered in the order | killed | `certificates_valid_at_the_time_and_cas_are_tried_before_the_others` |
| P11 | the last of equally deep failures kept | killed | `the_first_of_equally_deep_failures_is_kept` |
| P12 | the shallowest failure kept | killed | `the_deepest_failure_is_kept_whatever_order_the_candidates_came_in` |
| P13 | the caller's max_path_len not a limit of the search | killed | `the_depth_limit_is_the_lower_of_the_limits_and_the_inputs` |
| P14 | depth limit off by one | killed | `the_depth_limit_is_the_lower_of_the_limits_and_the_inputs` |
| P15 | attempt budget off by one | killed | `candidates_lists_every_path_to_every_anchor_in_the_order_they_would_be_tried` |
| P16 | step budget off by one | killed | `the_number_of_certificates_entered_is_bounded_and_the_bound_is_reported` |
| P17 | the attempt budget stops the search without saying so | killed | `candidates_lists_every_path_to_every_anchor_in_the_order_they_would_be_tried` |
| P18 | the step budget stops the search without saying so | killed | `the_number_of_certificates_entered_is_bounded_and_the_bound_is_reported` |
| P19 | a target that is an anchor not refused | killed | `the_target_that_is_an_anchor_has_no_path` |
| P20 | an anchor's own certificate allowed in the pool as a node | killed | `the_pool_may_hold_the_target_duplicates_and_the_anchors_certificate` |
| P21 | duplicates of the target and of the pool not removed | killed | `the_pool_may_hold_the_target_duplicates_and_the_anchors_certificate` |
| P22 | a later dead end of the same depth replaces the first | killed | `the_deepest_dead_end_is_reported_and_the_first_of_equally_deep_ones` |
| P23 | the shallowest dead end reported | killed | `the_deepest_dead_end_is_reported_and_the_first_of_equally_deep_ones` |
| P24 | a dead end never reported as self-signed | killed | `a_pool_certificate_is_never_an_anchor` |
| P25 | a later dead end replaces TooLong | killed | `the_depth_limit_is_the_lower_of_the_limits_and_the_inputs` |
| P26 | budget reason shadows the failure of candidates | killed | `the_deepest_failure_is_kept_whatever_order_the_candidates_came_in` |
| P27 | a node may be its own issuer candidate | equivalent |  |
| P7b | key identifier mismatch eliminates an anchor | killed | `an_anchor_whose_key_identifier_differs_is_still_tried` |

## `extras/certpath-fetch`: `src/cms.rs`, `src/issuers.rs`, `src/url.rs`, `src/check.rs`, `src/build.rs`

| # | Mutant | Result | Killed by |
|---|---|---|---|
| C1 | signers allowed | killed | `what_is_not_the_degenerate_signed_data_is_refused_with_its_reason` |
| C2 | content and type of the encapsulated content not checked | killed | `what_is_not_the_degenerate_signed_data_is_refused_with_its_reason` |
| C3 | the content type not checked | killed | `what_is_not_the_degenerate_signed_data_is_refused_with_its_reason` |
| C4 | skipped members not counted | killed | `the_members_that_are_not_x509_certificates_are_skipped_and_counted` |
| C5 | the cap off by one | killed | `the_number_of_certificates_is_capped` |
| C6 | an empty certificate set accepted | killed | `the_members_that_are_not_x509_certificates_are_skipped_and_counted` |
| C7 | DER only: indefinite lengths refused | killed | `a_ber_message_with_indefinite_lengths_reads` |
| C8 | a second certificates field accepted | killed | `what_is_not_the_degenerate_signed_data_is_refused_with_its_reason` |
| C9 | trailing data accepted | killed | `what_is_not_the_degenerate_signed_data_is_refused_with_its_reason` |
| C10 | the version type not checked | killed | `what_is_not_the_degenerate_signed_data_is_refused_with_its_reason` |
| C11 | the signerInfos type not checked | killed | `what_is_not_the_degenerate_signed_data_is_refused_with_its_reason` |
| I1 | PEM not refused | killed | `pem_garbage_and_the_wrong_status_are_refused_by_their_own_reasons` |
| I2 | any status accepted | killed | `alternative_locations_are_tried_in_order_until_one_gives_the_issuer` |
| I3 | any content type accepted | killed | `a_single_der_certificate_is_fetched_and_the_content_decides` |
| I4 | a missing content type always allowed | killed | `a_single_der_certificate_is_fetched_and_the_content_decides` |
| I5 | ldap reported as ftp | killed | `ldap_and_ftp_are_refused_by_name_and_nothing_is_sent` |
| I6 | a single certificate not recognised | killed | `the_gap_below_an_anchor_is_filled_from_the_ca_issuers_location` |
| I7 | duplicates in a message kept | killed | `a_certs_only_message_gives_its_certificates_whatever_its_type` |
| I8 | unreadable members not counted | killed | `a_certs_only_message_gives_its_certificates_whatever_its_type` |
| I9 | an anchor never covers a gap | killed | `a_gap_that_is_not_one_is_not_fetched_for` |
| I10 | a self-issued certificate is asked for | killed | `a_gap_that_is_not_one_is_not_fetched_for` |
| I11 | key identifiers not considered for a known certificate | killed | `a_candidate_whose_key_identifier_says_it_is_another_key_does_not_close_the_gap` |
| I12 | a URI may be asked twice | killed | `a_location_is_asked_once_whatever_certificate_names_it_and_in_whatever_spelling` |
| I13 | fetch budget off by one | killed | `the_budgets_bound_what_a_chain_of_locations_can_cost` |
| I14 | pool budget off by one (location) | killed | `what_is_already_known_is_not_added_again_and_the_pool_cap_is_exact` |
| I15 | every location asked even when one answered | killed | `alternative_locations_are_tried_in_order_until_one_gives_the_issuer` |
| I16 | rounds off by one | killed | `what_is_fetched_is_followed_up_to_the_anchor_and_no_further` |
| I17 | pool budget off by one (certificate) | killed | `what_is_already_known_is_not_added_again_and_the_pool_cap_is_exact` |
| I18 | the ocsp locations read as caIssuers | killed | `the_ca_issuers_locations_are_read_and_only_those` |
| I19 | no extension read as unreadable | killed | `the_ca_issuers_locations_are_read_and_only_those` |
| I20 | an unreadable extension read as no location | killed | `the_ca_issuers_locations_are_read_and_only_those` |
| I21 | known certificates added again | killed | `what_is_already_known_is_not_added_again_and_the_pool_cap_is_exact` |
| I22 | the tried set keyed by the text, not the normalized URL | killed | `a_location_is_asked_once_whatever_certificate_names_it_and_in_whatever_spelling` |
| U1 | the scheme compared with case | killed | `statuses_schemes_and_sizes_are_refused` |
| U2 | the scheme compared with case (ftp) | killed | `statuses_schemes_and_sizes_are_refused` |
| U3 | ftp reported as ldap (CRL) | killed | `statuses_schemes_and_sizes_are_refused` |
| K1 | indirectCRL in the CRL not a classification | killed | `a_crl_that_asserts_indirect_crl_is_classified_though_its_point_names_no_crl_issuer` |
| K2 | a distribution point naming a cRLIssuer not a classification | killed | `what_the_point_serves_must_be_an_indirect_crl_of_the_named_issuer` |
| K4 | an unresolved indirect CRL not withheld | killed | `an_indirect_crl_whose_issuer_cannot_be_found_is_withheld_and_fails_hard` |
| K5 | a withheld CRL handed to the checker as the CA's own | equivalent |  |
| K6 | the revocation of the issuer's path not fetched | killed | `an_indirect_crl_is_fetched_from_the_point_and_used_through_its_issuers_path` |
| K7 | a delegated CRL handed over as the CA's own | killed | `the_issuer_of_an_indirect_crl_is_looked_up_among_the_certificates_known` |
| K8 | the cRLIssuer of a point not noticed | killed | `an_indirect_crl_is_fetched_from_the_point_and_used_through_its_issuers_path` |
| K9 | the issuer's path not validated | killed | `the_issuer_must_be_certified_from_the_anchor_for_crl_signing` |
| K10 | no nesting | killed | `an_indirect_crl_is_fetched_from_the_point_and_used_through_its_issuers_path` |
| K11 | the point's cRLIssuer not recorded | killed | `an_indirect_crl_is_fetched_from_the_point_and_used_through_its_issuers_path` |
| K12 | the path's own certificates not offered as CRL issuers | killed | `the_issuer_of_an_indirect_crl_may_be_a_certificate_of_the_path_itself` |
| B1 | the pool not offered as CRL issuers | killed | `the_issuer_of_an_indirect_crl_is_looked_up_among_the_certificates_known` |
| B2 | fetch_issuers ignored | killed | `a_leaf_alone_is_completed_from_its_ca_issuers_location_and_validates` |
| B3 | failure not reported as the deepest error | killed | `the_search_budget_of_the_options_reaches_the_search` |
| B4 | a found path marked exhausted | killed | `a_leaf_alone_is_completed_from_its_ca_issuers_location_and_validates` |
| B5 | exhaustion not reported | killed | `the_search_budget_of_the_options_reaches_the_search` |
| B6 | every path accepted | killed | `the_search_budget_of_the_options_reaches_the_search` |
| K3 | the CA's own indirect CRL gets an issuer path | killed | `an_indirect_crl_of_the_certificate_issuer_is_the_cas_own` |
| K13 | a CRL that is the CA's own for one certificate is withheld for all | killed | `a_crl_that_is_the_cas_own_for_one_certificate_and_another_issuers_for_a_second_is_not_withheld` |
| K14 | own origins not considered | killed | `a_crl_that_is_the_cas_own_for_one_certificate_and_another_issuers_for_a_second_is_not_withheld` |
| K15 | a CRL that is own for any certificate is not examined | killed | `a_crl_that_is_the_cas_own_for_one_certificate_and_another_issuers_for_a_second_is_not_withheld` |

## `extras/certpath-cli`: `src/validate.rs`

| # | Mutant | Result | Killed by |
|---|---|---|---|
| L1 | one candidate path only (no backtracking) | killed | `a_certificate_of_the_issuers_name_that_leads_nowhere_is_backed_out_of` |
| L3 | --fetch-issuers accepted without the feature | killed | `fetch_issuers_needs_the_feature_and_adds_only_candidates` |
| L5 | self-signed dead end told as a missing issuer | killed | `an_untrusted_root_and_a_missing_issuer_are_no_path` |
| L7 | no anchors given to the search | killed | `a_corrupted_signature_is_rejected_not_unsupported` |
| L2 | --fetch-issuers ignored | killed | `fetch_issuers_needs_the_feature_and_adds_only_candidates` |
