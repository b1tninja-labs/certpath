# Mutation check of the revocation tests

Written 2026-12-04. `D:/temp/claude/certpath-revoc-mutate/mutate.py` (outside the repository) applies one textual mutant at a time to a copy of the tree, runs `cargo test --test crl --test revocation` (120 s cap), and restores the text. A mutant is killed when a test fails.

**56 mutants defined; all 56 were run and all 56 are killed.** [3] and [31] survived the first run; tests were added and both are killed on re-run. [8] (as first written) did not compile; it was replaced by an inverted version test, which is killed. [42] did not compile as first written (the enum lost its `#[default]`); it was redone by moving `#[default]` from `HardFail` to `SoftFail`, and is killed. [42] and [46] to [55] (the OCSP freshness window, the skip-extension variants, the `validate` skip wiring) were re-run on 2026-12-04 against the current tree, each with its own build and a 120 s cap, and all are killed by the tests named below. The first run used the tests as of commit c42aa42 plus the tests added since, as the table notes.

| # | Mutant | Result |
|---|---|---|
| 0 | crl: nextUpdate bound exclusive | killed by a_crl_must_be_current_at_the_validation_time |
| 1 | crl: thisUpdate bound exclusive (current_at) | killed by a_crl_must_be_current_at_the_validation_time |
| 2 | crl: thisUpdate bound exclusive (started) | killed by a_crl_must_be_current_at_the_validation_time |
| 3 | crl: CRL without nextUpdate used | first run SURVIVED; killed after adding an open-ended CRL with a delta: a_stale_complete_crl_is_usable_only_with_a_current_delta |
| 4 | crl: CRL issuer name not compared | killed by a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it, crl_issuer_path_revocation_is_checked |
| 5 | crl: signature always ok | killed by a_delta_crl_is_combined_only_when_the_four_conditions_hold, the_crl_issuer_must_be_the_certificate_issuer_and_the_signature_must_verify |
| 6 | crl: cRLSign not required | killed by a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it, the_anchor_certificate_key_usage_is_checked_when_the_caller_gives_it,  |
| 7 | crl: absent keyUsage accepted (RFC 10007 undone) | killed by the_crl_issuer_certificate_needs_key_usage_with_crlsign |
| 8 | crl: key usage check inverted by version | original did not compile; replaced by an inverted version test, killed |
| 9 | crl: key usage check never | killed by a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it, the_anchor_certificate_key_usage_is_checked_when_the_caller_gives_it,  |
| 10 | crl: onlyContainsUserCerts ignored | killed by the_idp_user_ca_and_attribute_flags_scope_the_crl |
| 11 | crl: onlyContainsCACerts ignored | killed by the_idp_user_ca_and_attribute_flags_scope_the_crl |
| 12 | crl: onlyContainsAttributeCerts ignored | killed by the_idp_user_ca_and_attribute_flags_scope_the_crl |
| 13 | crl: IDP name not matched | killed by a_relative_distribution_point_name_is_appended_to_the_issuer_name, distribution_point_and_issuing_distribution_point_names_must_agree, idp_n |
| 14 | crl: reasons (e) check removed | killed by reasons_are_collected_across_crls_until_all_are_covered |
| 15 | crl: IDP and DP reasons united not intersected | killed by reasons_are_collected_across_crls_until_all_are_covered |
| 16 | crl: not revoked after any CRL | killed by reasons_are_collected_across_crls_until_all_are_covered |
| 17 | crl: removeFromCRL allowed in a complete CRL | killed by certificate_hold_is_a_revocation_and_remove_from_crl_is_not_in_a_complete_crl |
| 18 | crl: delta base number reversed | killed by a_delta_crl_is_combined_only_when_the_four_conditions_hold |
| 19 | crl: delta number order reversed | killed by a_delta_crl_is_combined_only_when_the_four_conditions_hold |
| 20 | crl: delta AKI not compared | killed by a_delta_crl_is_combined_only_when_the_four_conditions_hold |
| 21 | crl: delta IDP not compared | killed by a_delta_crl_is_combined_only_when_the_four_conditions_hold |
| 22 | crl: delta currency not checked | killed by a_delta_crl_is_combined_only_when_the_four_conditions_hold |
| 23 | crl: oldest delta preferred | killed by a_delta_crl_updates_the_complete_crl |
| 24 | crl: delta never required | killed by a_complete_crl_that_needs_a_delta_and_has_none_cannot_clear_a_certificate, a_stale_complete_crl_is_usable_only_with_a_current_delta, hostile |
| 25 | crl: stale CRL used without delta | killed by a_crl_must_be_current_at_the_validation_time, a_stale_complete_crl_is_usable_only_with_a_current_delta, openssl_fixtures::openssl_built_chai |
| 26 | crl: certificate issuer not tracked | killed by a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it, crl_issuer_path_revocation_is_checked |
| 27 | crl: serial not compared | killed by a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it, a_listed_certificate_is_revoked_with_its_reason, hostile_crls_never_pa |
| 28 | crl: certificateIssuer in a direct CRL accepted | killed by a_certificate_issuer_extension_belongs_to_an_indirect_crl |
| 29 | crl: critical unknown CRL extension ignored | killed by a_crl_that_does_not_read_or_has_an_unprocessable_critical_extension_is_not_used |
| 30 | crl: critical unknown entry extension ignored | killed by a_crl_that_does_not_read_or_has_an_unprocessable_critical_extension_is_not_used |
| 31 | crl: unsigned algorithm accepted | first run SURVIVED; killed after adding a_crl_signed_with_id_alg_unsigned_is_never_used |
| 32 | crl: cRLIssuer without indirect accepted | killed by a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it |
| 33 | crl: issuer path revocation not checked | killed by crl_issuer_path_revocation_is_checked |
| 34 | crl: in-progress path never recognised | killed by crl_issuer_path_revocation_is_checked |
| 35 | crl: checker ignores the position check | killed by the_checker_answers_only_for_the_path_it_was_built_over |
| 36 | crl: OCSP revoked ignored | killed by ocsp_answers_stand_in_for_a_missing_crl_but_never_override_a_revocation |
| 37 | crl: OCSP good never stands in | killed by ocsp_answers_stand_in_for_a_missing_crl_but_never_override_a_revocation |
| 38 | crl: OCSP record of another certificate used | killed by ocsp_answers_stand_in_for_a_missing_crl_but_never_override_a_revocation |
| 39 | crl: relative name base count | killed by a_relative_distribution_point_name_is_appended_to_the_issuer_name |
| 40 | crl: relative name last RDN not compared | killed by a_relative_distribution_point_name_is_appended_to_the_issuer_name |
| 41 | crl: assumed DP names not matched | killed by a_relative_distribution_point_name_is_appended_to_the_issuer_name, idp_names_against_the_assumed_distribution_point_and_a_crl_issuer_only_on |
| 42 | rev: missing info default soft (`#[default]` moved to `SoftFail`) | killed by missing_information_is_a_hard_failure_unless_the_caller_softens_it |
| 43 | rev: hard fail maps to not revoked | killed by a_complete_crl_that_needs_a_delta_and_has_none_cannot_clear_a_certificate, crl_issuer_path_revocation_is_checked, missing_information_is_a_h |
| 44 | rev: soft fail maps to unknown | killed by missing_information_is_a_hard_failure_unless_the_caller_softens_it |
| 45 | rev: OCSP thisUpdate in the future current | killed by ocsp_answers_stand_in_for_a_missing_crl_but_never_override_a_revocation |
| 46 | rev: OCSP nextUpdate exclusive | killed by ocsp_record_is_current_inside_its_window |
| 47 | rev: OCSP window exclusive | killed by ocsp_answers_stand_in_for_a_missing_crl_but_never_override_a_revocation |
| 48 | rev: OCSP no window counts | killed by ocsp_record_is_current_inside_its_window |
| 49 | rev: OCSP status not passed | killed by ocsp_answers_stand_in_for_a_missing_crl_but_never_override_a_revocation |
| 50 | rev: skip honoured for a CA | killed by norevavail_and_ocsp_nocheck_skip_the_status_check |
| 51 | rev: skip honoured for any value | killed by norevavail_and_ocsp_nocheck_skip_the_status_check |
| 52 | rev: skip for noRevAvail only | killed by norevavail_and_ocsp_nocheck_skip_the_status_check |
| 53 | rev: skip for ocsp-nocheck only | killed by norevavail_and_ocsp_nocheck_skip_the_status_check |
| 54 | rev: nocheck OID wrong arc | killed by norevavail_and_ocsp_nocheck_skip_the_status_check |
| 55 | result: skip never applied | killed by norevavail_and_ocsp_nocheck_skip_the_status_check |
