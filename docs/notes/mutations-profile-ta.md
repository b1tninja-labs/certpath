# Mutants run against the strict profile, the trust anchor formats and the second reader

Written 2026-12-05 (backlog B5, B6 and the second reader row). One mutant at a time, each run with `cargo test` over the
tests named, 120 s cap (every run took under 10 s), the file restored after each. The scripts are scratch outside the tree.
Tests: `profile` and `compliance` for B5; `trust_anchor_info`, `compliance` and `anchor_constraints` for B6; `conformance`
for the second reader.

## B5: the strict profile mapping and mechanism

Against x509kit commit `77cdef2` (51 findings: 43 fatal, 8 warnings).

| # | Mutant | Result | Killed by |
|---|---|---|---|
| 1 to 43 | `disposition(f)` made `Warning` for each of the 43 fatal findings, one at a time (an arm placed before the real ones) | all killed | `each_finding_is_provoked_and_mapped_by_the_strict_profile` (the fixture of `f` is accepted and warns instead of refusing; the mapping is also asserted equal to the table written in the test and to the requirement of the finding) |
| 44 to 51 | `disposition(f)` made `Fatal` for each of the 8 warning findings, one at a time | all killed | the same test; for `legacy-string-in-subject`, `end-entity-without-subject-key-identifier` and `policy-mappings-not-critical` also `upper_bounds_are_fatal_only_under_the_strict_profile`, `authority_key_identifier_must_match_the_issuers_subject_key_identifier_when_strict` and `the_lint_runs_over_every_certificate_of_the_path` |
| 52 | the fall-back arm for a finding the function does not list: `Must` made a warning | **survived, equivalent** | no finding reaches the arm today (all 51 are listed, and the test fails when x509kit adds one without a fixture), so no test can see it; it is the behaviour for the next finding |
| 53 | `profile_waived` ignored | killed | `each_finding_is_provoked_and_mapped_by_the_strict_profile`, `the_profile_lint_is_an_opt_in_input_to_validate`, and the existing strict tests (`asn1_upper_bounds_are_enforced`, `upper_bounds_are_fatal_only_under_the_strict_profile`, the key identifier test) |
| 54 | the last fatal finding reported instead of the first | killed | `real_certificates_trip_the_findings_recorded_in_the_notes` (certificate 09 has four), `the_profile_lint_is_an_opt_in_input_to_validate` |
| 55 | warnings recorded at position 0 | killed | `the_lint_runs_over_every_certificate_of_the_path` |
| 56 | the lint result ignored | killed | four tests |
| 57 | `Step::Profile` replaced by `Step::Extensions` | killed | four tests |
| 58 | `Output::warnings` always empty | killed | four tests |
| 59 | the profile checks run when `strict_profile` is off | killed | the strict-profile and conformance tests that run with it off (`asn1_upper_bounds_are_enforced`, `extensions_are_refused_in_a_version_1_or_2_certificate`, `no_rev_avail_in_a_ca_or_beside_revocation_pointers_is_invalid`, ...) |
| 60 | a fatal finding reported at position 0 | killed | `the_lint_runs_over_every_certificate_of_the_path` |
| 61 | a warning treated as fatal in `lint` | killed | six tests |

## B6: the trust anchor formats

| # | Mutant | Result | Killed by |
|---|---|---|---|
| 1 | the content type identifier's last arc changed | killed | `the_content_type_identifier_is_the_one_of_appendix_a` |
| 2 | list size cap `>=` to `>` (10,001 entries accepted) | killed | `sizes_are_bounded` |
| 3 | an empty list accepted | killed | `trust_anchor_list_holds_one_or_more_choices` |
| 4 | the entry position of a list error always 0 | killed | `trust_anchor_list_holds_one_or_more_choices` |
| 5 | the input cap off by one | killed | `sizes_are_bounded` |
| 6 | the implicit tag of the constructed fields restored to `31` instead of `30` | killed | five tests |
| 7 | the synthetic certificate of a `tbsCert` given tag `31` | killed | three tests |
| 8 | the `[0]` version of a `TBSCertificate` not skipped when finding its algorithm | killed | three tests |
| 9 | the long-form DER length of the synthetic certificate written as `81` always | killed | `trust_anchor_choice_has_its_three_alternatives` (a `TBSCertificate` of 300 octets) |
| 10 | an encoded default version accepted | killed | `the_syntax_is_enforced_field_by_field` |
| 11 | version 1 and version 2 swapped in the check | killed | the same |
| 12, 13 | `taTitle` bounds 1..=65 and 0..=64 | killed | the same |
| 14 | an empty `taName` accepted | killed | the same, `errors_carry_no_input`, `trust_anchor_list_holds_one_or_more_choices` |
| 15 to 17 | the certificate's subject, key, subject key identifier not compared with `taName`, `pubKey`, `keyId` (one at a time) | killed | `an_embedded_certificate_must_agree_and_its_extensions_yield_to_the_controls` |
| 18 | `policyQualifiers` allowed | killed | `the_syntax_is_enforced_field_by_field` |
| 19 | a duplicate policy allowed | killed | the same |
| 20 | the policy cap off by one | killed | `sizes_are_bounded` |
| 21 to 23 | `policyFlags`: four bits allowed, not a named bit list, bit 0 and bit 1 swapped | killed | `the_syntax_is_enforced_field_by_field`, `policy_flags_are_the_three_initial_booleans` |
| 24 | `inhibitAnyPolicy` read from bit 0 | killed | `policy_flags_are_the_three_initial_booleans` |
| 25 | `requireExplicitPolicy` without `policySet` allowed | killed | `the_syntax_is_enforced_field_by_field` |
| 26 | a negative `pathLenConstraint` allowed | killed | the same |
| 27 | an oversized `pathLenConstraint` read as 0 | killed | `path_len_constraint_becomes_max_path_length` |
| 28 | the extension cap off by one | killed | `sizes_are_bounded` |
| 29 to 31 | `exts`: an encoded `critical FALSE`, a duplicate, an empty list accepted | killed | `extensions_of_the_information` |
| 32 | a critical unrecognised extension never counted | killed | `extensions_of_the_information` |
| 33 | a non-critical extension counted as critical | killed | `every_field_of_trust_anchor_info_is_read`, `extensions_of_the_information` |
| 34 | the missing `certPath` error changed | killed | three tests |
| 35, 36 | the embedded certificate, or the information, dropped from the anchor | killed | `an_embedded_certificate_must_agree_and_its_extensions_yield_to_the_controls`, `extensions_of_the_information`, `name_constr_enters_the_initial_subtrees_whatever_the_enforce_input_says` |
| 37 | the DER depth limit raised to 4096 | killed | `sizes_are_bounded` |
| 38 | `nameConstr` not applied | killed | `name_constr_enters_the_initial_subtrees_whatever_the_enforce_input_says` and the embedded certificate test |
| 39 to 41 | each of the three policy flags not ORed into the inputs | killed | `policy_flags_are_the_three_initial_booleans` |
| 42 | `pathLenConstraint` not mapped | killed | `path_len_constraint_becomes_max_path_length` |
| 43 | `policySet` not mapped | killed | `policy_set_intersects_the_user_initial_policy_set` |
| 44 | a `policySet` naming `anyPolicy` not recognised | killed | the same |
| 45 | an unrecognised critical extension of `exts` not refused | killed | `extensions_of_the_information` |
| 46 to 49 | the certificate's name constraints, policy flags (policyConstraints and inhibitAnyPolicy), `pathLenConstraint`, `certificatePolicies` still applied although a control replaces them (one at a time) | killed | `an_embedded_certificate_must_agree_and_its_extensions_yield_to_the_controls` (the `certificatePolicies` case has its own assertions, added while listing the mutants because no test pinned that correspondence) |
| 50 | the controls applied only when `anchor_constraints` is `Enforce` | killed | `name_constr_enters_the_initial_subtrees_whatever_the_enforce_input_says`, `path_len_constraint_becomes_max_path_length`, `policy_flags_are_the_three_initial_booleans` |
| 51 | the list of extensions ignored by RFC 5914 2.6 emptied | **survived, equivalent** | all four extensions are recognised by `critical::classify`, which already keeps them from counting as unrecognised; the list is the statement of 2.6 and a guard for a change of the classification |

## The second reader

| # | Mutant | Result | Killed by |
|---|---|---|---|
| 1 to 7 | the table checker: a missing row, an unknown step, a missing finding word, a nonexistent test, an ignored test, a duplicate row, an empty test column not reported (one at a time) | killed | the crafted tables of `second_reader_review_of_section_6_1` |
| 8 | the step list without `6.1.3(a)(4)` | killed | the count and the missing row |
| 9 to 11 | the note: a row of `6.1.4 (l)` made an unknown step, a named test misspelt, a finding word replaced | killed | `second_reader_review_of_section_6_1` |

The checker proves that every step of RFC 5280 6.1.1 to 6.1.5 has a row, a finding and live tests; whether a named test
fails when its step regresses is the property of that test, recorded in `docs/notes/audit.md` and the other
`mutations-*.md` files.
