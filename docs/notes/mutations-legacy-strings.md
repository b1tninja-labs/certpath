# Mutants run against the legacy string names, the upper bounds and the key identifiers (2026-12-05)

One mutant at a time on `src/names/transcode.rs`, `src/names.rs`, `src/name_constraints.rs`, `src/inputs.rs`, `src/result.rs`,
`src/profile.rs` and `src/critical.rs`, each run with `cargo test --no-fail-fast --test names --test compliance --test profile
--test critical` (plus `--test nameconstraints` for the name constraint mutants) under a 120 second cap (the longest run took
a few seconds), then the file restored byte for byte from a copy. The runner is outside the repository.

| # | Mutant | Result | Killed by |
|---|---|---|---|
| 1 | BMPString accepts a surrogate cell (replaced by U+FFFD) | killed | `bmp_and_universal_transcoding_agrees_with_python_codecs`, `transcoders_refuse_what_the_string_types_cannot_hold` |
| 2 | BMPString odd octet count not refused | killed | the same two |
| 3 | UniversalString length not checked | killed | the same two |
| 4 | UniversalString accepts a value above U+10FFFF or a surrogate | killed | the same two |
| 5 | Latin-1 reading shifted by one | killed | `legacy_names_chain_as_openssl_chains_them`, `teletex_is_refused_by_default_and_read_as_latin1_on_request`, `teletex_bmp_and_universal_strings_are_prepared_for_comparison` |
| 6 | `Latin1` treated as `Refuse` | killed | the same three |
| 7 | `NameOptions::new()` selects `Latin1` | killed | `teletex_is_refused_by_default_and_read_as_latin1_on_request`, `ascii_attribute_values_are_prepared` |
| 8 | the `#[default]` of `TeletexMapping` moved to `Latin1` | not compiled | the attribute is required on the one variant; the default is also pinned by `NameOptions::new` (7) and `teletex_is_refused_by_default_and_read_as_latin1_on_request` |
| 9 | a BMPString compared by its text without preparation | killed | `bmp_and_universal_values_are_prepared_for_comparison` |
| 10 | a UniversalString not transcoded | killed | `bmp_and_universal_values_are_prepared_for_comparison`, the compliance test |
| 11 | a failed transcoding reported as `Unsupported` instead of `Malformed` | **survived**, equivalent through the public API | x509kit's `typed_value` refuses a surrogate cell or an odd length before the transcoder runs, so `text_of` never sees one; the transcoder's refusals are tested directly (1 to 4) |
| 12 | `PathState::initialise` does not pass the name options to the name constraint state | killed | the compliance test (directoryName permitted and excluded) |
| 13 | name constraint test of a `directoryName` ignores the options | killed | the compliance test |
| 14 | name constraint intersection ignores the options | killed (after surviving the first run) | the compliance test gained case (5), a second intermediate whose permitted subtree is a Teletex spelling of the first's |
| 15 | chaining (6.1.3 (a) (4)) ignores the options | killed | the compliance test (1) |
| 16 | self-issuance ignores the options | killed | the compliance test (4), a self-issued intermediate that must not count against `pathLenConstraint` 0 |
| 17 | upper bound `>` becomes `>=` | killed | `each_ub_bound_is_enforced_at_its_value`, `bounds_are_counted_in_characters_for_every_string_type`, `asn1_upper_bounds_are_enforced` |
| 18 | the minimum length check dropped (empty value, country of one character) | killed | `each_ub_bound_is_enforced_at_its_value`, `upper_bounds_are_fatal_only_under_the_strict_profile` |
| 19 | `ub-common-name` 65, `ub-locality-name` 64, `ub-name` 32767, `ub-emailaddress-length` 254, country minimum 1 (five mutants) | killed | `each_ub_bound_is_enforced_at_its_value`, `asn1_upper_bounds_are_enforced` |
| 20 | UTF8String, BMPString or UniversalString length counted in octets (three mutants) | killed | `bounds_are_counted_in_characters_for_every_string_type` |
| 21 | a TeletexString measured without the Latin-1 mapping | killed | `bounds_are_counted_in_characters_for_every_string_type`, `upper_bounds_are_fatal_only_under_the_strict_profile` |
| 22 | surname, or serialNumber, not bounded | killed | `each_ub_bound_is_enforced_at_its_value` |
| 23 | issuer not measured; subject not measured | killed | `upper_bounds_are_fatal_only_under_the_strict_profile`; `asn1_upper_bounds_are_enforced` |
| 24 | `strict_profile` ignored (the checks always run) | killed | the three profile tests, `asn1_upper_bounds_are_enforced` |
| 25 | the strict check ignores `teletex_mapping`; the step of the error changed | killed | `upper_bounds_are_fatal_only_under_the_strict_profile` |
| 26 | key identifier mismatch inverted | killed | `authority_key_identifier_must_match_the_issuers_subject_key_identifier_when_strict` |
| 27 | the anchor certificate is not the first issuer; the previous certificate never updated; the error step changed (three mutants) | killed | the same test |
| 28 | subjectKeyIdentifier, authorityKeyIdentifier or cRLDistributionPoints dropped from the recognised set (three mutants) | killed | `key_identifiers_are_recognised_extensions`, `recognised_set_is_declared_once` |
| 29 | the three extensions recognised but not decoded | killed | `key_identifiers_are_recognised_extensions` |

One mutant survived as equivalent (11), one did not compile (8), and one survived its first run (14) and was killed once the test was
added. A mutation that is not listed was not run.
