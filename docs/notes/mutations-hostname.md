# Mutants run against the hostname tests

2026-12-04. One mutant at a time against `src/hostname.rs`, each applied by an exact text replacement, run with
`cargo test --lib hostname` and then `cargo test --test hostname` under a 120 second cap, then reverted. "Killed" means
at least one test failed (the first failing tests are named). The runner was a throwaway script outside the repository.
Mutants M1 to M45 below; a mutant whose replacement did not apply or did not compile was fixed and re-run, so none is
recorded as skipped. Three survived and are equivalent mutants.

| Mutant | Row (the test that must kill it) | Change | Result |
|---|---|---|---|
| M1 | `reference_identifiers_are_caller_inputs` | references tried last to first | killed: `reference_identifiers_are_caller_inputs` |
| M2 | `reference_identifiers_are_caller_inputs` | invalid references not refused | killed: `reference_identifiers_are_caller_inputs` and six more |
| M3 | `reference_identifiers_are_caller_inputs` | an empty list falls through to `Mismatch` | killed: `reference_identifiers_are_caller_inputs` |
| M4 | `reference_identifiers_are_caller_inputs` | an `rfc822Name` counts as a DNS-ID | killed: `reference_identifiers_are_caller_inputs` |
| M5 | `subject_common_name_is_never_a_fallback` | CN (subject text) consulted when there is no `subjectAltName` | killed: `subject_common_name_is_never_a_fallback`, `openssl_hostname_fixtures_agree_with_the_oracle` |
| M6 | `subject_common_name_is_never_a_fallback` | CN consulted after a `subjectAltName` mismatch | killed: `subject_common_name_is_never_a_fallback` and five more |
| M7 | `dns_id_matches_label_by_label_case_insensitively` | exact comparison is case-sensitive | killed: `dns_id_matches_label_by_label_case_insensitively` and four more |
| M8 | same | a label may start with a hyphen | killed: `dns_id_matches_label_by_label_case_insensitively` |
| M9 | same | the explicit `is_ascii` test on the whole name removed | **survived, equivalent**: `label_ok` accepts only ASCII alphanumerics and hyphen, so a non-ASCII octet fails there; the explicit test is a second line of defence kept for the reader |
| M10 | same | no 63 octet label limit | killed: `dns_id_matches_label_by_label_case_insensitively`, `wildcard_is_left_most_whole_label_and_one_label` |
| M11 | same | no 253 octet name limit | killed: `dns_id_matches_label_by_label_case_insensitively` |
| M12 | same | empty labels accepted | killed: `srv_and_uri_ids_match_with_their_service_type` and two more |
| M13 | same | a digits-only last label accepted | killed: `dns_id_matches_label_by_label_case_insensitively`, `ip_id_is_an_octet_for_octet_match_with_san_ipaddress` and one more |
| M14 | same | an underscore accepted in a label | killed: `srv_and_uri_ids_match_with_their_service_type`, `dns_id_matches_label_by_label_case_insensitively` |
| M15 | same | NUL accepted in a label | killed: `dns_id_matches_label_by_label_case_insensitively`, `wildcard_is_left_most_whole_label_and_one_label` |
| M16 | same | a trailing hyphen accepted | killed: `dns_id_matches_label_by_label_case_insensitively` |
| M17 | `wildcard_is_left_most_whole_label_and_one_label` | the wildcard matches any number of labels | killed: `wildcard_is_left_most_whole_label_and_one_label` and three more |
| M18 | same | the wildcard also matches zero labels | killed: `wildcard_is_left_most_whole_label_and_one_label`, the oracle test |
| M19 | same | the wildcard option ignored for presented names | killed: `wildcard_is_left_most_whole_label_and_one_label` |
| M20 | same | a wildcard allowed in a reference identifier | killed: `wildcard_is_left_most_whole_label_and_one_label`, `dns_id_matches_label_by_label_case_insensitively` |
| M21 | same | the label comparison after the star made case-sensitive and the one-label rule dropped | killed: `wildcard_is_left_most_whole_label_and_one_label` |
| M22 | same | a `*` label allowed at any position, not only the first | **survived, equivalent**: such a name (`www.*.example`) is then compared whole against a reference, and a reference cannot contain `*`, so it still never matches; the position rule is kept so the name is also not a valid presented identifier |
| M23 | same | a one-label reference matched by `*.label` (the wildcard stands for nothing) | killed after a test was added (`!w("example", "*.example")`): `wildcard_is_left_most_whole_label_and_one_label` |
| M24 | `ip_id_is_an_octet_for_octet_match_with_san_ipaddress` | only the first four octets compared | killed: `ip_id_is_an_octet_for_octet_match_with_san_ipaddress`, the oracle test |
| M25 | same | any reference length accepted | killed: `ip_id_is_an_octet_for_octet_match_with_san_ipaddress`, `hostile_certificates_and_references_never_panic` |
| M26 | same | an IP reference matches a `dNSName` that spells it | killed: `ip_id_is_an_octet_for_octet_match_with_san_ipaddress` |
| M27 | same | a digits-only last label accepted as a DNS name | killed: `ip_id_is_an_octet_for_octet_match_with_san_ipaddress` and two more |
| M28 | `outcome_is_the_matched_reference_or_a_mismatch` | the first reference always reported | killed: `outcome_is_the_matched_reference_or_a_mismatch`, `reference_identifiers_are_caller_inputs` |
| M29 | same | a mismatch is accepted (fail open) | killed: eight tests |
| M30 | same | an unreadable `subjectAltName` read as absent | killed: `subject_common_name_is_never_a_fallback` and one more |
| M31 | same | the mismatch reported as another error | killed: six tests |
| M32 | `srv_and_uri_ids_match_with_their_service_type` | the SRV service compared case-sensitively | killed: `srv_and_uri_ids_match_with_their_service_type` |
| M33 | same | the SRV service not compared | killed: same |
| M34 | same | the `otherName` type not checked | killed: same |
| M35 | same | the URI scheme not compared | killed: same |
| M36 | same | the URI scheme compared case-sensitively | killed: same |
| M37 | same | the URI host not compared | killed: same |
| M38 | same | the SRVName may be followed by more octets | killed after the unit test `srv_name_reads_exactly_one_ia5_string` was added (the reader refuses a value with a second element, so the integration test alone did not reach it) |
| M39 | same | the SRVName tag not checked | killed: the unit test |
| M40 | same | the SRV underscore optional | killed: `srv_and_uri_ids_match_with_their_service_type` |
| M41 | same | a non-numeric URI port accepted | killed: same |
| M42 | same | a second `@` accepted in the authority (the last host wins) | killed after the case `sip://x@voice.college.example@evil.example/` was added |
| M43 | same | a URI without `//` accepted | killed: same row's test |
| M44 | same | the SRV domain wildcard ignores the option | **survived, equivalent**: the second check `dns_matches(rd, pd, wildcards)` repeats the option, so a wildcard still cannot match with the option off |
| M45 | same | a non-minimal long-form length accepted | killed: the unit test |

An earlier run of the list found M23, M38, M42 and M45 alive; the tests named above were added and the list re-run in full.
Equivalent mutants (M9, M22, M44) were left in the code deliberately as redundant checks, not removed.
