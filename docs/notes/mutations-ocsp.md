# Mutation check of the OCSP tests

Written 2026-12-05. `D:/temp/claude/wt3/ocsp-mut/mutate.py` (outside the repository) applies one textual mutant at a time to `src/ocsp.rs`, runs `cargo test --test ocsp --test revocation` (120 s cap each, one cargo job at a time), and restores the file. A mutant is killed when a test fails; a mutant that does not compile is not counted.

**116 mutants defined, all run. 100 were killed by the first test suite; 16 survived (or did not apply as written) and were killed after the tests of the "Corners" section of `tests/ocsp.rs` were added or the mutant was rewritten; none survives.** The mutants are one per rule of `docs/notes/ocsp.md`; the Result column names the test that fails.

Not mutated: `Kids::next`/`peek` plumbing (every parse goes through it), `Verified::produced_at` beyond F12, and the 3-octet DER length form of the issuer name hash (the test writer in `tests/common` cannot build a 65 536-octet name). The `certid_hash` filter that an early draft held was removed rather than mutated: MD2, MD5 and unclassified hashes have no output length, so the digest step already refuses them.

| # | Mutant (rule) | Result |
|---|---|---|
| S1 | status maps to the right typed refusal | killed by an_error_status_is_a_typed_refusal_and_never_a_record |
| S2 | status 4 (unused) is refused | killed by an_error_status_is_a_typed_refusal_and_never_a_record |
| S3 | an error status with responseBytes is malformed | killed by an_error_status_is_a_typed_refusal_and_never_a_record |
| S4 | status ENUMERATED tag | first run: survived; killed after adding a test: tags_of_the_response_wrappers_are_checked |
| S5 | responseType must be id-pkix-ocsp-basic | killed by only_the_basic_response_type_is_read |
| S6 | responseBytes absent on successful | killed by an_error_status_is_a_typed_refusal_and_never_a_record |
| D1 | top level is DER | first run: survived; killed after adding a test: the_encoding_must_be_exactly_der |
| D2 | inner response is DER | first run: survived; killed after adding a test: tags_of_the_response_wrappers_are_checked |
| V1 | an encoded default version is malformed | killed by the_response_data_version_is_v1_and_v1_is_not_encoded |
| V2 | version field is read | killed by the_response_data_version_is_v1_and_v1_is_not_encoded |
| G1 | signature whole octets | first run: survived; killed after adding a test: the_signature_is_a_whole_number_of_octets |
| G2 | signature is a BIT STRING | first run: survived; killed after adding a test: tags_of_the_response_wrappers_are_checked |
| T1 | times are calendar dates | killed by times_are_generalized_time_in_the_rfc_5280_form |
| T2 | times are GeneralizedTime | first run: survived; killed after adding a test: times_must_be_generalized_time_by_tag |
| T3 | nextUpdate not before thisUpdate | killed by a_window_that_ends_before_it_starts_is_malformed |
| T4 | time conversion: days | killed by a_good_response_signed_by_the_issuer_gives_the_record, openssl_responses_stop_being_current (and others) |
| T5 | time conversion: minutes | killed by openssl_responses_stop_being_current, openssl_times_are_read_as_generalized_time |
| C1 | good maps to good | killed by a_delegated_responder_needs_every_condition_of_the_rfc, a_good_response_signed_by_the_issuer_gives_the_record (and others) |
| C2 | unknown maps to unknown | killed by good_revoked_and_unknown_become_the_three_statuses, openssl_responses_parse_and_select_the_right_answer (and others) |
| C3 | good has an empty NULL | killed by good_revoked_and_unknown_become_the_three_statuses |
| C4 | revocation reason is validated | killed by good_revoked_and_unknown_become_the_three_statuses |
| C5 | revoked has the [0] reason tag | first run: survived; killed after adding a test: revoked_info_is_exactly_a_time_and_an_optional_tagged_reason |
| C6 | RevokedInfo has no extra element | first run: survived; killed after adding a test: revoked_info_is_exactly_a_time_and_an_optional_tagged_reason |
| I1 | CertID serial is a minimal INTEGER | killed by the_certid_must_match_hash_name_key_and_serial |
| I2 | CertID serial is an INTEGER | first run: survived; killed after adding a test: certid_serial_is_an_integer_and_extensions_have_three_fields_at_most |
| I3 | CertID has no extra element | killed by explicit_wrappers_hold_exactly_one_element |
| E1 | extensions: no duplicates | killed by an_extension_list_is_well_formed |
| E2 | extensions: not empty | killed by an_extension_list_is_well_formed, explicit_wrappers_hold_exactly_one_element |
| E3 | extensions: critical encoded only as TRUE | killed by an_extension_list_is_well_formed |
| E4 | extensions: bound | killed by lists_are_bounded |
| E5 | extensions: critical flag read | killed by a_critical_extension_that_is_not_understood_is_refused |
| E6 | extension has no extra element | first run: survived; killed after adding a test: certid_serial_is_an_integer_and_extensions_have_three_fields_at_most |
| B1 | certs: bound | killed by lists_are_bounded |
| B2 | singles: bound | killed by lists_are_bounded |
| B3 | certs: not empty | killed by lists_are_bounded |
| X1 | explicit wrapper holds exactly one | killed by explicit_wrappers_hold_exactly_one_element |
| X2 | sequence tag checked | killed by an_extension_list_is_well_formed |
| X3 | octet string tag checked | killed by a_nonce_extension_that_is_not_an_octet_string_is_malformed |
| X4 | oid tag checked | first run: survived; killed after adding a test: certid_serial_is_an_integer_and_extensions_have_three_fields_at_most |
| X5 | responseBytes is [0] | first run: survived; killed after adding a test: tags_of_the_response_wrappers_are_checked |
| X6 | certs is [0] | first run: survived; killed after adding a test: tags_of_the_response_wrappers_are_checked |
| X7 | responseExtensions is [1] | first run: survived; killed after adding a test: tags_of_the_response_wrappers_are_checked |
| X8 | signed octets are the encoding of ResponseData | killed by a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer, a_critical_extension_that_is_not_understood_is_refused (and others) |
| X9 | signature octets | killed by a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer, a_critical_extension_that_is_not_understood_is_refused (and others) |
| R1 | ResponderID byName tag | killed by a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer, a_certificate_that_is_not_the_named_responder_is_not_used (and others) |
| H1 | digest length must match the algorithm | killed by a_provider_that_cannot_hash_is_reported_not_treated_as_a_match |
| H2 | refusal is remembered | killed by a_provider_that_cannot_hash_is_reported_not_treated_as_a_match, the_issuer_signs_by_name_or_by_key_hash |
| H3 | der header: short form bound | killed by the_issuer_name_hash_covers_names_of_every_encoded_length |
| H4 | der header: long form length octets | killed by the_issuer_name_hash_covers_names_of_every_encoded_length |
| H5 | der header: tag is SEQUENCE | killed by a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer, a_critical_extension_that_is_not_understood_is_refused (and others) |
| M1 | certid: serial compared | killed by openssl_refuses_these_responders_and_so_does_certpath, openssl_responses_parse_and_select_the_right_answer (and others) |
| M2 | certid: name hash compared | killed by the_certid_must_match_hash_name_key_and_serial |
| M3 | certid: key hash compared | killed by the_certid_must_match_hash_name_key_and_serial |
| M4 | certid: name hash over header and content | killed by a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer, a_critical_extension_that_is_not_understood_is_refused (and others) |
| M5 | certid: hash algorithm of the CertID is used | killed by openssl_nonces_are_compared, openssl_responses_parse_and_select_the_right_answer (and others) |
| K1 | byKey is SHA-1 | killed by hostile_openssl_responses_never_panic_and_never_flip_the_answer, openssl_responses_parse_and_select_the_right_answer (and others) |
| K2 | byKey: key bits without unused-bits octet | killed by hostile_openssl_responses_never_panic_and_never_flip_the_answer, openssl_responses_parse_and_select_the_right_answer (and others) |
| K3 | byKey: whole octets only | killed by keys_with_unused_bits_are_not_hashed |
| K4 | byName compared | killed by a_certificate_that_is_not_the_named_responder_is_not_used, a_delegate_bearing_the_cas_name_is_told_apart_by_its_key (and others) |
| A1 | signature: id-alg-unsigned refused | killed by id_alg_unsigned_is_never_a_signature |
| A2 | verdict unsupported is distinct | killed by a_signature_that_does_not_verify_is_refused |
| A3 | verdict rejected is refused | killed by a_delegate_bearing_the_cas_name_is_told_apart_by_its_key, a_signature_that_does_not_verify_is_refused (and others) |
| A4 | the issuer's key verifies the issuer's response | killed by a_critical_extension_that_is_not_understood_is_refused, a_delegate_bearing_the_cas_name_is_told_apart_by_its_key (and others) |
| A5 | signer reported: issuer | killed by a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer, a_good_response_signed_by_the_issuer_gives_the_record (and others) |
| A6 | signer reported: delegated | killed by a_delegate_bearing_the_cas_name_is_told_apart_by_its_key, a_delegated_responder_needs_every_condition_of_the_rfc (and others) |
| A7 | delegated: signature under the responder's key | killed by a_delegate_bearing_the_cas_name_is_told_apart_by_its_key, a_delegated_responder_needs_every_condition_of_the_rfc (and others) |
| A8 | not found vs digest unsupported | killed by the_issuer_signs_by_name_or_by_key_hash |
| A9 | issuer in certs detected by name | killed by a_delegate_bearing_the_cas_name_is_told_apart_by_its_key |
| A10 | issuer in certs detected by key | killed by a_delegate_bearing_the_cas_name_is_told_apart_by_its_key |
| A11 | issuer branch requires responder id match | killed by a_certificate_that_is_not_the_named_responder_is_not_used, a_delegate_bearing_the_cas_name_is_told_apart_by_its_key (and others) |
| A12 | delegate: responder id matched against the cert | killed by a_certificate_that_is_not_the_named_responder_is_not_used, keys_with_unused_bits_are_not_hashed |
| P1 | delegate: critical extensions processed | killed by a_delegated_responder_needs_every_condition_of_the_rfc |
| P2 | delegate: issued by the issuer's name | killed by a_delegated_responder_needs_every_condition_of_the_rfc, openssl_refuses_these_responders_and_so_does_certpath |
| P3 | delegate: signed by the issuer's key | killed by the_delegated_responder_signs_with_its_own_key, the_responder_certificate_must_be_signed_by_the_issuer_key |
| P4 | delegate: target signed by the same key | killed by the_delegated_responder_signs_with_its_own_key, the_delegation_and_the_certificate_checked_share_the_issuers_key |
| P5 | delegate: valid at the time | killed by a_delegated_responder_needs_every_condition_of_the_rfc, openssl_refuses_these_responders_and_so_does_certpath |
| P6 | delegate: id-kp-OCSPSigning | killed by a_delegate_bearing_the_cas_name_is_told_apart_by_its_key, a_delegated_responder_needs_every_condition_of_the_rfc (and others) |
| P7 | delegate: any EKU purpose is not enough | killed by a_delegated_responder_needs_every_condition_of_the_rfc |
| P8 | delegate: revocation checked or waived | killed by a_delegated_responder_without_nocheck_is_refused_unless_the_caller_accepts_it, openssl_refuses_these_responders_and_so_does_certpath |
| P10 | delegate: waiver is the caller's | killed by a_delegated_responder_without_nocheck_is_refused_unless_the_caller_accepts_it, openssl_refuses_these_responders_and_so_does_certpath |
| P11 | delegate: missing EKU is no authority | first run: did not run as written (anchor / compile); killed after adding a test: a_delegate_bearing_the_cas_name_is_told_apart_by_its_key |
| N1 | nonce: equal | killed by openssl_nonces_are_compared, the_nonce_is_checked_by_the_policy_the_caller_chose |
| N2 | nonce: a different one is refused | killed by openssl_nonces_are_compared, the_nonce_is_checked_by_the_policy_the_caller_chose |
| N3 | nonce: required means present | killed by openssl_nonces_are_compared, the_nonce_is_checked_by_the_policy_the_caller_chose |
| N4 | nonce: preferred tolerates absence | killed by openssl_nonces_are_compared, the_nonce_is_checked_by_the_policy_the_caller_chose |
| N5 | nonce: expected length bounded | killed by the_nonce_is_checked_by_the_policy_the_caller_chose |
| N6 | nonce: response length bounded | killed by the_nonce_is_checked_by_the_policy_the_caller_chose |
| N7 | nonce: not sent is ignored | killed by a_cert_in_the_response_that_is_the_issuer_signs_as_the_issuer, a_critical_extension_that_is_not_understood_is_refused (and others) |
| N8 | nonce: extnValue is an OCTET STRING | killed by a_nonce_extension_that_is_not_an_octet_string_is_malformed |
| N9 | nonce: extnValue exactly one element | killed by a_nonce_extension_that_is_not_an_octet_string_is_malformed |
| N10 | nonce reported as matched | killed by a_nonce_extension_that_is_not_an_octet_string_is_malformed, openssl_nonces_are_compared (and others) |
| Z1 | critical: unknown refused | killed by a_critical_extension_that_is_not_understood_is_refused |
| Z2 | critical: nonce understood | killed by a_nonce_extension_that_is_not_an_octet_string_is_malformed |
| Z3 | critical: extended revoke value NULL | killed by a_critical_extension_that_is_not_understood_is_refused |
| Z4 | critical: response extensions examined | killed by a_critical_extension_that_is_not_understood_is_refused |
| Z5 | critical: single extensions examined | killed by a_critical_extension_that_is_not_understood_is_refused |
| Q1 | single: no match | killed by a_provider_that_cannot_hash_is_reported_not_treated_as_a_match, openssl_refuses_these_responders_and_so_does_certpath (and others) |
| Q2 | single: conflicting status | killed by the_single_response_for_the_certificate_is_the_one_used |
| Q3 | single: conflicting this_update | killed by the_single_response_for_the_certificate_is_the_one_used |
| Q4 | single: conflicting next_update | killed by the_single_response_for_the_certificate_is_the_one_used |
| Q5 | digest unsupported reported | killed by a_provider_that_cannot_hash_is_reported_not_treated_as_a_match |
| Q6 | issuer name matches the certificate's | killed by openssl_refuses_these_responders_and_so_does_certpath, the_certificate_checked_must_be_the_issuers |
| Q7 | issuer key bits whole octets | killed by keys_with_unused_bits_are_not_hashed |
| Q8 | target certificate readable | first run: did not run as written (anchor / compile); killed after adding a test: the_certificate_checked_must_be_the_issuers |
| F1 | window: not yet valid (inclusive) | killed by the_window_is_this_update_through_next_update_inclusive |
| F2 | window: not yet valid is checked | killed by openssl_responses_stop_being_current, the_window_is_this_update_through_next_update_inclusive (and others) |
| F3 | window: nextUpdate inclusive | killed by openssl_responses_stop_being_current, the_window_is_this_update_through_next_update_inclusive |
| F4 | window: nextUpdate checked | killed by openssl_responses_stop_being_current, the_window_is_this_update_through_next_update_inclusive |
| F5 | window: no nextUpdate and no max_age | killed by openssl_times_are_read_as_generalized_time, without_next_update_the_callers_max_age_decides |
| F6 | window: max_age | killed by without_next_update_the_callers_max_age_decides |
| F7 | record max_age | killed by openssl_times_are_read_as_generalized_time, without_next_update_the_callers_max_age_decides |
| F8 | record this_update | killed by a_good_response_signed_by_the_issuer_gives_the_record, openssl_times_are_read_as_generalized_time (and others) |
| F9 | record next_update | killed by a_good_response_signed_by_the_issuer_gives_the_record, openssl_responses_drive_the_revocation_checker_end_to_end (and others) |
| F10 | record certificate | killed by a_good_response_signed_by_the_issuer_gives_the_record, openssl_responses_drive_the_revocation_checker_end_to_end (and others) |
| F11 | record status | killed by good_revoked_and_unknown_become_the_three_statuses, openssl_responses_drive_the_revocation_checker_end_to_end (and others) |
| F12 | produced_at | killed by a_good_response_signed_by_the_issuer_gives_the_record, openssl_times_are_read_as_generalized_time |
