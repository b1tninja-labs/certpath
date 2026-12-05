# Mutations of the CRL selection and of the fetching package

2026-12-05. Each mutant is one textual edit to one source file, applied alone; the tests are run with a 120 s cap and the file is
restored byte for byte (the runner is a script outside the repository, which checks first that the unmutated tests pass).
A mutant is **killed** when the run fails. Core mutants (`src/crl_select.rs`, and the two functions extracted from `src/crl.rs`)
run `cargo test --no-fail-fast --test crl_select --test compliance --test crl` in the repository; the others run the
tests of `extras/certpath-fetch` (`cargo test --no-fail-fast`, with `--features https` for the mutants of `src/https.rs` and for
the one of `src/http.rs` that follows an https to http redirect). Where the table gives one test, the first of those that failed.

Survivors, and what was done:

- **H3** (chunk sizes of more than 16 digits are left to the parser) is an equivalent mutant: `u64::from_str_radix` refuses 17 hexadecimal digits
  by itself, with the same error. The explicit guard is kept as a cheap, readable bound.
- **X2** (a close without `close_notify` is an error, in the TLS stream adapter) survives: the loopback server of
  `tests/https.rs` closes with `close_notify`, so the test cannot tell. The behaviour (a truncated TLS stream is read as the end of the stream, and the HTTP
  framing then decides) is documented in `docs/notes/fetch.md`; a test needs a server engine that drops the transport after the handshake, which tlskit-io's own tests have and this package does not copy.
- Not mutated, on purpose: removing the cap of a chunked, close-delimited or head read altogether (the loopback tests would then buffer an
  endless stream until the 5 s deadline, gigabytes on a fast loopback). The caps were mutated by one octet instead (H4, H5, H10, H11), which the
  boundary tests kill, and the endless servers are what show the cut.

Found by the mutants and fixed by a test: S3 (the reasons flag read for the cRLIssuer flag) and S18 (a delta CRL issued after the time) survived the
first tests; A12 (the 2001::/23 boundary), CF6 (the `nextUpdate` instant of `is_current`), CF10 (the octet bound of the cache) and O5, O19 (the default hash, a key with unused bits) too. Each has its test now. A bounded-memory
check was not made of the HTTP client beyond the caps.

## The core: `crl_select` and the functions extracted from `crl`

| Mutant | Edit | Result | Test that failed first |
|---|---|---|---|
| C1 | refactored delta_matches: the BaseCRLNumber condition reversed | killed | `a_delta_crl_is_combined_only_when_the_four_conditions_hold` (+5 more) |
| C2 | refactored delta_matches: the authority key identifier is not compared | killed | `a_delta_crl_is_combined_only_when_the_four_conditions_hold` (+1 more) |
| C3 | refactored in_scope: onlyContainsCACerts is not checked | killed | `the_complete_crl_is_chosen_by_issuer_and_scope` (+1 more) |
| C4 | refactored in_scope: the CRL issuer is not matched | killed | `a_delegated_indirect_crl_is_used_when_its_issuer_is_certified_for_it` (+2 more) |
| S1 | certificate freshestCRL pointers labelled complete | killed | `freshest_crl_pointers_select_the_delta_crl` (+1 more) |
| S2 | the reasons flag of a pointer is never set | killed | `pointers_list_the_uris_of_the_distribution_points_and_the_freshest_crl` |
| S3 | the cRLIssuer flag of a pointer is read from the reasons | killed | `pointers_list_the_uris_of_the_distribution_points_and_the_freshest_crl` |
| S4 | a distribution point without a URI is not counted | killed | `pointers_list_the_uris_of_the_distribution_points_and_the_freshest_crl` |
| S5 | an unreadable cRLDistributionPoints is read as none | killed | `an_extension_that_cannot_be_read_is_never_read_as_no_pointers` |
| S6 | an unreadable freshestCRL is read as none | killed | `an_extension_that_cannot_be_read_is_never_read_as_no_pointers` |
| S7 | a delta CRL's freshestCRL is followed | killed | `a_complete_crls_freshest_crl_names_its_delta_crls_and_a_delta_names_none` |
| S8 | a delta CRL is taken for a complete one | killed | `a_delta_is_asked_for_only_when_the_certificate_or_the_crl_names_a_freshest_crl` (+4 more) |
| S9 | a complete CRL issued after the time is a candidate | killed | `a_missing_not_yet_issued_or_expired_complete_crl_is_reported_by_kind` |
| S10 | a complete CRL without nextUpdate is a candidate | killed | `a_missing_not_yet_issued_or_expired_complete_crl_is_reported_by_kind` |
| S11 | a complete CRL with removeFromCRL is a candidate | killed | `crls_that_cover_only_some_reasons_or_list_remove_from_crl_are_judged_as_the_checker_judges_them` |
| S12 | the scope of 6.3.3 (b) is not checked | killed | `a_certificate_without_distribution_points_is_matched_against_the_assumed_one` (+2 more) |
| S13 | an expired complete CRL is preferred to a current one | killed | `a_current_complete_crl_beats_an_expired_one_of_a_higher_number` |
| S14 | the lower CRL number wins | killed | `the_complete_crl_is_chosen_by_issuer_and_scope` (+1 more) |
| S15 | the earlier thisUpdate wins a tie | killed | `a_current_complete_crl_beats_an_expired_one_of_a_higher_number` |
| S16 | the complete CRL's own freshestCRL does not ask for a delta | killed | `a_delta_is_asked_for_only_when_the_certificate_or_the_crl_names_a_freshest_crl` |
| S17 | use-deltas false is ignored | killed | `a_delta_is_asked_for_only_when_the_certificate_or_the_crl_names_a_freshest_crl` |
| S18 | a delta CRL issued after the time is taken | killed | `a_delta_must_combine_with_the_complete_crl_by_the_rules_of_5_2_4` |
| S19 | a delta CRL need not combine with the complete CRL | killed | `a_delta_must_combine_with_the_complete_crl_by_the_rules_of_5_2_4` (+1 more) |
| S20 | the earlier current delta CRL wins | killed | `a_delta_must_combine_with_the_complete_crl_by_the_rules_of_5_2_4` |
| S21 | an expired delta CRL is taken as current | killed | `a_delta_must_combine_with_the_complete_crl_by_the_rules_of_5_2_4` |
| S22 | an expired complete CRL is not reported | killed | `a_missing_not_yet_issued_or_expired_complete_crl_is_reported_by_kind` (+1 more) |
| S23 | an expired complete CRL is reported even with a current delta | killed | `an_expired_complete_crl_stands_only_with_a_current_delta` |
| S24 | an expired delta CRL is reported as missing | killed | `a_delta_must_combine_with_the_complete_crl_by_the_rules_of_5_2_4` |
| S25 | a delta is not asked for beside an expired complete CRL | killed | `an_expired_complete_crl_stands_only_with_a_current_delta` |
| S26 | the assumed distribution point is numbered | killed | `a_certificate_without_distribution_points_is_matched_against_the_assumed_one` |
| S27 | the delta CRLs are left out of the used set | killed | `a_delta_is_asked_for_only_when_the_certificate_or_the_crl_names_a_freshest_crl` (+1 more) |
| S28 | one covered point makes the selection complete | killed | `every_distribution_point_has_its_own_selection_and_its_own_missing` |

## The fetching package

| Mutant | Edit | Result | Test that failed first |
|---|---|---|---|
| A1 | 100.64.0.0/10 is global | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` (+1 more) |
| A2 | 169.254.0.0/16 is global | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` (+1 more) |
| A3 | 172.16.0.0/12 is cut to a /13 | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A4 | 240.0.0.0/8 is global | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A5 | 224.0.0.0/8 is global | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A6 | an IPv4-mapped IPv6 address is judged as IPv6 | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A7 | 6to4 addresses are judged as IPv6 | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A8 | NAT64 addresses are judged as IPv6 | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A9 | fc00::/7 and fe80::/10 are global | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` (+1 more) |
| A10 | 2001:db8::/32 is global | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A11 | 3fff::/20 is cut to a /24 | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| A12 | 2001::/23 is cut to a /24 | killed | `only_globally_reachable_addresses_are_global_by_the_rfc_6890_tables` |
| CF1 | PEM is not told from other bodies | killed | `pem_is_refused_whatever_the_type_says_and_so_is_everything_that_is_not_a_crl` |
| CF2 | any content type is accepted | killed | `only_the_content_types_of_a_crl_are_accepted` |
| CF3 | the freshness policy is not applied | killed | `an_expired_complete_crl_is_not_taken_from_the_server_as_current` (+2 more) |
| CF4 | a CRL issued at the time is not yet valid | killed | `the_freshness_policy_follows_this_update_and_next_update` |
| CF5 | a CRL whose nextUpdate is the time is stale | killed | `the_freshness_policy_follows_this_update_and_next_update` |
| CF6 | is_current excludes nextUpdate | killed | `a_der_crl_is_fetched_and_its_times_are_read` |
| CF7 | the cache serves expired entries | killed | `the_cache_keeps_a_crl_until_its_next_update_and_is_keyed_by_the_normalized_uri` |
| CF8 | the cache key is the raw text | killed | `the_cache_keeps_a_crl_until_its_next_update_and_is_keyed_by_the_normalized_uri` |
| CF9 | the cache evicts the entry that expires last | killed | `the_cache_is_bounded_in_entries_and_in_octets` |
| CF10 | the cache is not bounded in octets | killed | `the_cache_is_bounded_in_entries_and_in_octets` |
| CF11 | an expired CRL is cached | killed | `the_cache_keeps_a_crl_until_its_next_update_and_is_keyed_by_the_normalized_uri` |
| CF12 | the octet count is not reduced on removal | killed | `the_cache_keeps_a_crl_until_its_next_update_and_is_keyed_by_the_normalized_uri` |
| CF13 | a 404 is read as a CRL | killed | `a_crl_that_cannot_be_fetched_is_a_hard_failure_by_default_and_soft_only_on_request` (+3 more) |
| CF14 | a missing content type is always accepted | killed | `only_the_content_types_of_a_crl_are_accepted` |
| CF15 | an ldap URI is not told as an unsupported scheme | killed | `statuses_schemes_and_sizes_are_refused` |
| F1 | noRevAvail is fetched for | killed | `a_certificate_that_skips_the_status_check_is_not_fetched_for_and_a_ca_with_no_rev_avail_is_refused` |
| F2 | every route to a CRL is fetched | killed | `alternative_routes_to_one_crl_stop_at_the_first_that_works` |
| F3 | soft failure by default | killed | `a_certificate_cannot_point_the_client_at_the_hosts_own_network` (+3 more) |
| F4 | use-deltas is not passed to the checker | killed | `a_delta_crl_named_by_the_certificates_freshest_crl_is_fetched_and_combined` |
| F5 | one round more than allowed | killed | `the_number_of_requests_a_certificate_can_cause_is_bounded` |
| F6 | one CRL more than allowed | killed | `the_number_of_requests_a_certificate_can_cause_is_bounded` |
| F7 | a required nonce is only preferred | killed | `the_callers_ocsp_options_reach_the_core_checker` |
| F8 | the configured CRLs are not fetched | killed | `a_crl_that_cannot_be_fetched_is_a_hard_failure_by_default_and_soft_only_on_request` (+2 more) |
| F9 | the unchecked-responder option is dropped | killed | `the_callers_ocsp_options_reach_the_core_checker` |
| F10 | the OCSP max age is dropped | killed | `the_callers_ocsp_options_reach_the_core_checker` |
| F11 | CRLs are fetched in OCSP-only mode | killed | `a_certificate_cannot_point_the_client_at_the_hosts_own_network` (+3 more) |
| F12 | OCSP is asked in CRL-only mode | killed | `the_configured_crls_serve_a_certificate_with_no_distribution_point` |
| F13 | a cache hit is reported as a fetch | killed | `the_cache_spares_the_second_fetch` |
| F14 | the caller's soft failure is dropped | killed | `a_crl_that_cannot_be_fetched_is_a_hard_failure_by_default_and_soft_only_on_request` (+2 more) |
| F15 | a request without a nonce expects one | killed | `the_callers_ocsp_options_reach_the_core_checker` |
| H1 | Transfer-Encoding beside Content-Length is accepted | killed | `the_message_framing_of_rfc_9112_6_3_is_refused_when_it_is_ambiguous` |
| H2 | two different Content-Length values: the first wins | killed | `the_message_framing_of_rfc_9112_6_3_is_refused_when_it_is_ambiguous` |
| H3 | chunk sizes of more than 16 digits are left to the parser | SURVIVED |  |
| H4 | a chunked body may exceed the limit by one octet | killed | `an_endless_body_is_cut_at_the_limit` |
| H5 | a close-delimited body may exceed the limit by one octet | killed | `an_endless_body_is_cut_at_the_limit` |
| H6 | a field name may hold any octet (whitespace before the colon) | killed | `heads_that_are_not_valid_messages_are_refused` |
| H7 | a bare LF is accepted | killed | `heads_that_are_not_valid_messages_are_refused` |
| H8 | a bare CR is accepted | killed | `heads_that_are_not_valid_messages_are_refused` |
| H9 | control characters are accepted | killed | `heads_that_are_not_valid_messages_are_refused` |
| H10 | a head may exceed the limit by one octet | killed | `an_oversized_head_is_refused_with_or_without_its_end` |
| H11 | one field more than the limit is accepted | killed | `an_oversized_head_is_refused_with_or_without_its_end` |
| H12 | no total deadline on reads | killed | `a_server_that_stalls_or_trickles_is_cut_off_by_the_timeouts` |
| H13 | redirect loops are not detected | killed | `redirects_are_followed_within_the_policy` |
| H14 | six redirects are followed | killed | `redirects_are_followed_within_the_policy` |
| H15 | http to https is followed without the caller's say | killed | `a_redirect_never_leaves_https_and_enters_it_only_when_allowed` |
| H16 | https to http is followed | killed | `a_redirect_from_https_to_http_is_never_followed` |
| H17 | a POST is repeated after a 303 | killed | `a_post_is_redirected_only_where_the_method_is_kept` |
| H18 | one private address among public ones is allowed | killed | `the_default_policy_refuses_addresses_that_are_not_globally_reachable` |
| H19 | non-global addresses are allowed by default | killed | `a_certificate_cannot_point_the_client_at_the_hosts_own_network` (+1 more) |
| H20 | a content coding is accepted | killed | `the_message_framing_of_rfc_9112_6_3_is_refused_when_it_is_ambiguous` |
| H21 | HTTP/2.0 is accepted as a version | killed | `heads_that_are_not_valid_messages_are_refused` |
| H22 | a 204 or 304 has a body | killed | `bodies_are_delimited_by_length_by_chunks_or_by_the_close` |
| H23 | Host without the port | killed | `a_get_carries_the_fields_of_rfc_9112_and_nothing_else` (+1 more) |
| H24 | the request asks for gzip | killed | `a_get_carries_the_fields_of_rfc_9112_and_nothing_else` |
| H25 | two Location fields are accepted | killed | `redirects_are_followed_within_the_policy` |
| H26 | a 101 is skipped as interim | killed | `bodies_are_delimited_by_length_by_chunks_or_by_the_close` |
| H27 | trailer fields are not counted | killed | `bad_chunking_is_refused` |
| H28 | a chunk-size line may be long | killed | `bad_chunking_is_refused` |
| H29 | text after a chunk size need not be an extension | killed | `bad_chunking_is_refused` |
| H30 | obsolete line folds are not unfolded | killed | `heads_that_are_not_valid_messages_are_refused` |
| H31 | CR left on header lines | killed | `a_post_is_redirected_only_where_the_method_is_kept` (+5 more) |
| H32 | gzip then chunked is read as chunked | killed | `the_message_framing_of_rfc_9112_6_3_is_refused_when_it_is_ambiguous` |
| O1 | base64url instead of base64 | killed | `a_certificate_without_a_responder_is_told_so_and_a_nonce_source_is_asked_for_the_nonce` (+4 more) |
| O2 | a slash is left raw in the GET path | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+4 more) |
| O3 | 255 octets is a POST | killed | `a_request_is_a_get_up_to_255_octets_of_url_and_a_post_beyond` |
| O4 | any nonce length is accepted | killed | `the_nonce_extension_is_the_example_of_rfc_9654_2_1` |
| O5 | the default CertID hash is SHA-1 | killed | `the_defaults_are_sha_256_and_no_nonce_and_a_key_with_unused_bits_is_not_hashed` |
| O6 | the key hash is over the whole SubjectPublicKeyInfo | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+4 more) |
| O7 | the name hash is over the name's content | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+4 more) |
| O8 | the serial is an OCTET STRING | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+4 more) |
| O9 | no NULL parameters on the hash | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+4 more) |
| O10 | the extension value is the bare nonce | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+4 more) |
| O11 | requestExtensions has the wrong tag | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+4 more) |
| O12 | any response content type is accepted | killed | `a_response_is_a_200_with_the_ocsp_response_type_and_a_body_within_the_cap` |
| O13 | any status is accepted | killed | `a_response_is_a_200_with_the_ocsp_response_type_and_a_body_within_the_cap` (+1 more) |
| O14 | an empty response is accepted | killed | `a_response_is_a_200_with_the_ocsp_response_type_and_a_body_within_the_cap` |
| O15 | caIssuers locations are responders | killed | `responder_urls_are_the_id_ad_ocsp_locations_of_the_authority_info_access` |
| O16 | a second slash is added after a trailing slash | killed | `a_request_is_a_get_up_to_255_octets_of_url_and_a_post_beyond` (+1 more) |
| O17 | a forced POST is a GET | killed | `a_good_ocsp_answer_validates_the_path_and_the_request_was_openssls` (+1 more) |
| O18 | a forced GET is a POST | killed | `a_request_is_a_get_up_to_255_octets_of_url_and_a_post_beyond` |
| O19 | a key with unused bits is hashed | killed | `the_defaults_are_sha_256_and_no_nonce_and_a_key_with_unused_bits_is_not_hashed` |
| U1 | userinfo is accepted | killed | `a_url_that_is_not_http_is_refused_by_the_url_parser_before_a_request` (+1 more) |
| U2 | port 0 is accepted | killed | `urls_are_parsed_normalized_and_refused_by_the_rules` |
| U3 | a network-path reference is a path | killed | `locations_are_resolved_as_rfc_3986_5_4_says` |
| U4 | an empty reference loses the base query | killed | `locations_are_resolved_as_rfc_3986_5_4_says` |
| U5 | the merge keeps the last segment of the base path | killed | `locations_are_resolved_as_rfc_3986_5_4_says` (+1 more) |
| U6 | a reference with a space is resolved | killed | `locations_are_resolved_as_rfc_3986_5_4_says` |
| X1 | the server name is not given to the handshake | killed | `a_crl_is_fetched_over_https_and_the_callers_authenticator_decides_trust` |
| X2 | a close without close_notify is an error | SURVIVED |  |
