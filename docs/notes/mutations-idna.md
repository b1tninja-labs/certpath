# Mutants run against the IDNA2008, URI and name checks (2026-12-05)

Each mutant below was applied once to the real file, the tests were run, and the file was restored (one mutant at a time, each
run capped at 120 s; `cargo test` of the unit tests and of `idna`, `uri`, `hostname`, `nameconstraints`, `names`, `compliance`
and `audit`; the full suite, with PKITS, ran once at the end). The harness is a script
outside the repository that replaces one text, runs, and writes the file back from its original bytes. "Killed by" names the first
failing test; `cargo test` stops at the first failing test binary, so other tests may fail as well. A survivor is either
**equivalent** (explained) or got a test and a rerun (`b` rows).

The table lists 113 runs of the Rust code, the wiring and the generated tables: 93 killed, 17 survived and 3 did not run (two
compile errors, one text that did not match; their reruns are `I39b`, `I55b` and `U18b`, all killed). Of the 17 survivors, 6
survived because a test was missing (the overflow vectors for `i` and `n`, a continuation octet in a host, a spacing mark at
the start of a label, a left-joining letter before a ZWNJ, a Hebrew letter other than alef): each was given a test and the
rerun (`b`) killed it; 11 are equivalent or unreachable and are explained. The generated tables were mutated by mutating the
generator at 18.0.0 (`D` rows; `Joining_Type T only for Mn` is refused by the generator's own assertion against
`DerivedJoiningType.txt` and has no row). Thirteen mutants of the generator `tools/gen_idna_data.py` were run through
`--compare-rfc5892` at Unicode 5.2.0 (Appendix B of RFC 5892 is the oracle: any difference is a kill).

## Rust code, tables and wiring

| Id | Mutant | Result |
|---|---|---|
| I01 | adapt: first-time damp 700 replaced by 2 | killed by `a_labels_round_trip_and_fake_ones_are_refused` and others |
| I02 | adapt: later halving removed | killed by `rfc_3492_7_1_samples_encode` and others |
| I03 | adapt: delta / numpoints term dropped | killed by `rfc_3492_7_1_samples_encode` and others |
| I04 | threshold: k <= bias as k < bias | killed by `rfc_3492_7_1_samples_encode` and others |
| I05 | threshold: k >= bias + tmax as > | equivalent: at `k = bias + tmax` the other branch also gives `k - bias = tmax` |
| I06 | decode: a leading hyphen taken as the delimiter | killed by `punycode_decoding_accepts_both_cases_and_a_lone_hyphen_is_no_delimiter` |
| I07 | decode: i overflow not detected | survived; a test was added (`I07b`) |
| I08 | decode: w overflow not detected | equivalent: unreachable, the `i` checks fire first (a digit that continues is at least `t`, so `digit * w` overflows no later than `w * (36 - t)`; searched 2,000,000 random strings and a two-step construction for an input where the `w` check fires first: none; bias stays below about 140 for 32-bit deltas, so `t` is 26 from the fifth digit) |
| I09 | decode: a non-scalar value replaced by U+FFFD | killed by `punycode_decoding_never_yields_a_non_scalar` |
| I10 | digit_value: upper-case digits refused | killed by `punycode_decoding_accepts_both_cases_and_a_lone_hyphen_is_no_delimiter` and others |
| I11 | decode: n overflow not detected | survived; a test was added (`I11b`) |
| I12 | encode: delta not incremented for a code point below n | killed by `a_dc_label_with_non_ascii_text_is_converted_by_idna2008_or_malformed` |
| I13 | encode: the greatest code point instead of the least | killed by `a_labels_round_trip_and_fake_ones_are_refused` and others |
| I14 | encode: first-time flag of adapt always false | killed by `rfc_3492_7_1_samples_encode` and others |
| I15 | decode: first-time flag of adapt always false | killed by `a_labels_round_trip_and_fake_ones_are_refused` and others |
| I16 | in_ranges: partition point off by one | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| I17 | class_of: partition point off by one | killed by `derived_property_examples_of_rfc_5892` and others |
| I18 | ccc_of: partition point off by one | killed by `names::idna::tests::nfc_agrees_with_normalization_test_txt_extract` |
| I19 | bidi_of: partition point off by one | killed by `rfc_5893_the_bidi_rule` and others |
| I20 | check: NFC test removed | killed by `a_labels_round_trip_and_fake_ones_are_refused` and others |
| I21 | check: hyphen rule on the third position only | killed by `rfc_5891_4_2_label_tests` |
| I22 | check: trailing hyphen allowed | killed by `rfc_5891_4_2_label_tests` |
| I23 | check: leading combining mark allowed | killed by `rfc_5891_4_2_label_tests` and others |
| I24 | ZWJ rule always true | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| I25 | ZWNJ: after side checked against L,D instead of R,D | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| I26 | ZWNJ: transparent characters after not skipped | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| I27 | ZWNJ: transparent characters before not skipped | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| I28 | ZWNJ: the virama alternative removed | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| I29 | middle dot: both sides become either side | killed by `rfc_5892_appendix_a_contextual_rules` |
| I30 | keraia: the character before instead of after | killed by `rfc_5892_appendix_a_contextual_rules` |
| I31 | geresh: the character after instead of before | killed by `rfc_5892_appendix_a_contextual_rules` |
| I32 | katakana middle dot: any as all | killed by `rfc_5892_appendix_a_contextual_rules` |
| I33 | arabic-indic digits mixing allowed | killed by `rfc_5892_appendix_a_contextual_rules` |
| I34 | extended digits mixing allowed | killed by `rfc_5892_appendix_a_contextual_rules` |
| I35 | bidi: EN with AN allowed | killed by `rfc_5893_the_bidi_rule` |
| I36 | bidi: label may not end in EN | killed by `rfc_5892_appendix_a_contextual_rules` and others |
| I38 | bidi: first character EN accepted | killed by `rfc_5893_the_bidi_rule` |
| I39 | a_label_to_u_label: input not lower-cased | compile-error: rerun as `I39b` |
| I40 | a_label_to_u_label: round trip comparison removed | equivalent: the Punycode decoder is injective (RFC 3492 6.2 paragraph 4), so encoding the decoded string gives the lower-cased input; kept as RFC 5891 5.3 states it |
| I41 | u_label_to_a_label: A-label length not checked | equivalent: the symmetry check that follows (`a_label_to_u_label`) refuses an A-label over 63 octets with the same `TooLong` |
| I42 | u_label_to_a_label: symmetry check removed | equivalent, as I40: the decode of the encoding is the label |
| I43 | label_to_ascii: reserved LDH labels allowed | killed by `domains_convert_label_by_label_with_no_mapping` |
| I44 | domain_component_eq: case-sensitive | killed by `a_dc_label_with_non_ascii_text_is_converted_by_idna2008_or_malformed` |
| I45 | has_ace_prefix: case-sensitive | killed by `a_labels_round_trip_and_fake_ones_are_refused` and others |
| I46 | a_label_to_u_label: LDH shape not checked | killed by `a_labels_round_trip_and_fake_ones_are_refused` |
| I47 | a_label_to_u_label: 63-octet limit not checked | killed by `a_labels_round_trip_and_fake_ones_are_refused` |
| I48 | nfc: composition blocking test off by one | killed by `names::idna::tests::nfc_agrees_with_normalization_test_txt_extract` |
| I49 | nfc: leading non-starter marker removed | equivalent for this data: no primary composite has a non-starter as its first element (those are in `Full_Composition_Exclusion`), so the marker is never observable; kept as UAX #15 has it |
| I50 | nfc: canonical ordering by reversal | killed by `names::idna::tests::nfc_agrees_with_normalization_test_txt_extract` |
| I51 | nfc: second part of a decomposition dropped | killed by `names::idna::tests::nfc_handles_hangul_and_ordering` and others |
| I52 | nfc: Hangul without trailing jamo gets a T jamo | killed by `names::idna::tests::nfc_agrees_with_normalization_test_txt_extract` |
| I53 | domain_to_ascii: work bound loosened | equivalent in result: an input over the early bound is refused by the label limits right after (`TooLong`); only the work before the refusal differs |
| I54 | domain_to_ascii: 253-octet name limit removed | killed by `domains_convert_label_by_label_with_no_mapping` |
| I55 | domain_to_unicode: A-labels not converted | compile-error: rerun as `I55b` |
| I56 | domain_to_unicode: non-A-labels not checked | killed by `domains_convert_label_by_label_with_no_mapping` |
| I57 | bidi_domain_ok: all as any | killed by `rfc_5893_the_bidi_rule` |
| I58 | bidi_label_ok: applied to every label | killed by `rfc_5893_the_bidi_rule` |
| I39b | a_label_to_u_label: input not lower-cased | killed by `a_dc_label_with_non_ascii_text_is_converted_by_idna2008_or_malformed` |
| I55b | domain_to_unicode: A-labels not converted | killed by `u_labels_are_converted_by_idna2008_for_references_and_domain_components` |
| I07b | decode: i overflow not detected (rerun with the overflow vectors) | killed by `punycode_decoding_detects_each_overflow` |
| I08b | decode: w overflow not detected (rerun) | equivalent (as I08) |
| I11b | decode: n overflow not detected (rerun) | killed by `punycode_decoding_detects_each_overflow` |
| I59 | decode: k overflow not detected | equivalent: `k` grows by 36 per digit and the input is at most 1024 octets |
| I60 | check_u_label: 252-octet bound loosened | killed by `rfc_5891_4_2_label_tests` |
| I61 | punycode_decode: input bound removed | killed by `punycode_decoding_fails_closed` |
| I62 | punycode_encode: input bound removed | killed by `punycode_encoding_fails_closed` |
| H01 | hostname label_ok: xn-- labels not checked | killed by `u_labels_are_converted_by_idna2008_for_references_and_domain_components` |
| H02 | DnsU: converted name not checked as a DNS name | killed by `dns_references_with_non_ascii_octets_stay_refused_and_dns_u_converts_them` |
| H03 | UriU compared as a DNS name | killed by `reference_uri_ids_match_by_scheme_and_normalized_host` |
| H04 | URI-ID host not normalized | killed by `reference_uri_ids_match_by_scheme_and_normalized_host` |
| H05 | UriU: IRI not mapped | killed by `reference_uri_ids_match_by_scheme_and_normalized_host` |
| H06 | DnsU: no conversion | killed by `u_labels_are_converted_by_idna2008_for_references_and_domain_components` |
| N01 | labels_valid: xn-- labels not checked | killed by `name_constraint_dns_functions_use_the_same_rule` and others |
| N02 | smtp_domain: xn-- labels not checked | killed by `name_constraints_refuse_fake_a_labels_and_accept_valid_ones` |
| N03 | uri_host_normalised: never normalizes | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| N04 | uri_host_normalised: normalized host not checked | killed by `uri_constraints_apply_to_the_host` |
| N05 | uri_within: raw host | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| N06 | URI name check: raw host | killed by `uri_names_with_idn_hosts_are_constrained_as_a_labels` |
| NM1 | dc: invalid label reported as unsupported | killed by `a_dc_label_with_non_ascii_text_is_converted_by_idna2008_or_malformed` |
| U01 | lower-case hex digits in a triplet | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U02 | iprivate allowed outside the query | killed by `iri_characters_that_a_uri_cannot_hold_fail_the_mapping` |
| U03 | percent normalization decodes every octet | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U04 | remove_dot_segments: /../ keeps the previous segment | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U05 | ftp default port | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U06 | ldap default port | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U07 | empty path normalized for every scheme | killed by `rfc_3986_6_2_3_scheme_based_normalization_for_the_four_schemes` |
| U08 | high-octet detection off by one | survived; a test was added (`U08b`) |
| U09 | host lower-cased including triplet digits | killed by `idn_hosts_become_a_labels_by_idna2008_and_fake_ones_are_refused` |
| U10 | path starting with // after dot removal not refused | killed by `hostile_uris_never_panic_and_normalization_is_idempotent` |
| U11 | second @ in authority accepted | equivalent: `a@b@host` leaves `b@host` as the host, which the host check refuses (`@` is not a `reg-name` character) |
| U12 | IRI not normalized to NFC | killed by `reference_uri_ids_match_by_scheme_and_normalized_host` |
| U13 | empty port not dropped | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U14 | ucschar starts at 0x80 | killed by `iri_characters_that_a_uri_cannot_hold_fail_the_mapping` |
| U15 | converted host not lower-cased | killed by `idn_hosts_become_a_labels_by_idna2008_and_fake_ones_are_refused` |
| U16 | scheme not lower-cased | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U17 | default port never dropped | killed by `iris_and_uri_normalisation_for_uri_name_constraints` |
| U18 | invalid UTF-8 host not reported | skip: rerun as `U18b` |
| U19 | IPv6 literal not checked | killed by `strings_that_are_not_uris_are_refused` |
| U20 | reserved octet allowed in an internationalized host | equivalent: a reserved octet put into the host text is refused by `domain_to_ascii` (not LDH) with the same `Host` |
| D1 | data: virama is combining class 8 not 9 | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| D3 | data: Han left out of the katakana middle dot scripts | killed by `rfc_5892_appendix_a_contextual_rules` |
| D4 | data: Arabic number class AN recorded as EN | killed by `rfc_5893_the_bidi_rule` |
| D5 | data: Mc not a combining mark | survived; a test was added (`D5b`) |
| D6 | data: U+00E9 never composes | killed by `names::idna::tests::nfc_handles_hangul_and_ordering` |
| D7 | data: U+00E9 has no decomposition | killed by `names::idna::tests::nfc_handles_hangul_and_ordering` |
| D8 | data: right-joining left out of JT_RD | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| D9 | data: left-joining left out of JT_LD | survived; a test was added (`D9b`) |
| D10 | data: Hebrew script table empty | survived; a test was added (`D10b`) |
| U08b | high-octet detection off by one (rerun with the continuation-octet vectors) | killed by `idn_hosts_become_a_labels_by_idna2008_and_fake_ones_are_refused` |
| U18b | invalid UTF-8 host not reported | killed by `idn_hosts_become_a_labels_by_idna2008_and_fake_ones_are_refused` |
| D5b | data: Mc not a combining mark (rerun with the added vectors) | killed by `rfc_5891_4_2_label_tests` |
| D9b | data: left-joining left out of JT_LD (rerun with the added vectors) | killed by `rfc_5892_a1_a2_joiners_and_the_every_occurrence_rule_of_rfc_8753` |
| D10b | data: Hebrew script table empty (rerun with the added vectors) | killed by `rfc_5892_appendix_a_contextual_rules` |

## The generator (`--compare-rfc5892` at Unicode 5.2.0)

| Id | Mutant | Result |
|---|---|---|
| G1 | Unstable (B) category removed | killed: `--compare-rfc5892` at 5.2.0, 4,257 code points differ |
| G2 | `Join_Control` gives PVALID | killed: 2 differ |
| G3 | the three ignorable blocks not applied | killed: 59 differ |
| G4 | the section 2.6 exceptions not applied | killed: 41 differ |
| G5 | old Hangul jamo allowed | killed: 355 differ |
| G6 | case folding without the full (F) rows | killed: 38 differ |
| G7 | NFKC without compatibility mappings | killed: 2,154 differ |
| G8 | Mc left out of LetterDigits | killed: 268 differ |
| G9 | unassigned category ignores non-characters | killed: 66 differ |
| G10 | White_Space not ignorable | equivalent: every `White_Space` code point is DISALLOWED by another category (Zs, Zl, Zp, Cc are not letters), 0 differ |
| G11 | LDH range includes upper-case ASCII | killed: 32 differ |
| G12 | canonical ordering by code point, not by class | killed: 75 differ |
| G13 | Hangul LVT composition removed | killed: 10,773 differ |

## What the equivalent ones say

- The overflow checks of the Punycode decoder: `i` and `n` are pinned by the vectors `px902716a`, `l0902716a` and `wr503321e`
  (built with the variable-length integer of RFC 3492 3.3 for 2^32 - 100, 2^32 and 2^33). The check of `w` cannot fire first, and
  the check of `k` would need 10^8 digits: both stay as RFC 3492 6.2 writes the algorithm.
- The three round-trip tests of `a_label_to_u_label` and `u_label_to_a_label` (I40, I42, and the length of I41) are guards the
  decoder's injectivity makes redundant. They are the MUST of RFC 5891 5.3 and RFC 5890 2.3.2.1 paragraph 5, so they stay; the hostile
  sweep (`hostile_labels_never_panic_and_accepted_ones_round_trip`) asserts the symmetry from outside.
