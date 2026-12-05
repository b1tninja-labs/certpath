# Mutants run against the string preparation (2026-12-04)

One mutant at a time on `src/names/prep.rs` and `src/names.rs`, each run with `cargo test --lib --test names --test chain
--test nameconstraints --test audit` under a 120 second cap (the longest run took 13 seconds), then the file restored and
compared byte for byte with a copy. The runner is outside the repository. The data tables were not mutated: the
generated file is guarded by its checksum (`names::prep::tests::the_generated_tables_carry_their_checksum`), and
`NFKC` agrees with the Unicode 3.2.0 oracle for every code point (`docs/notes/oracles.md`).

| # | Mutant | Result | Killed by |
|---|---|---|---|
| 0 | inner space run becomes one space instead of two | killed | `a_space_before_a_combining_mark_is_not_a_space`, `ascii_preparation_agrees_with_the_full_one`, `rfc_4518_2_6_1_examples` |
| 1 | leading spaces also produce an inner pair | killed | `rfc_4518_2_6_1_examples`, `rfc_4518_2_2_map` |
| 2 | all-space string gives one space | killed | `rfc_4518_2_6_1_examples` |
| 3 | a space before a combining mark counts as a space | killed | `a_space_before_a_combining_mark_is_not_a_space` |
| 4 | U+2029 not mapped to SPACE (range `2028-2029` cut) | killed | `rfc_4518_2_2_map` |
| 5 | CR not mapped to SPACE | killed | `rfc_4518_2_2_map` |
| 6 | NEL (U+0085) not mapped to SPACE | killed | `rfc_4518_2_2_map` |
| 7 | U+FE0F not mapped to nothing | killed | `rfc_4518_2_2_map`, `tables_agree_with_the_rfc_text` (B.1 is inside the 4518 list) |
| 8 | U+1D17A not mapped to nothing | killed | `rfc_4518_2_2_map` |
| 9 | a multi-code-point B.2 fold truncated to one | killed | `rfc_4518_2_2_map` |
| 10 | U+FFFD not prohibited | killed | `rfc_4518_2_3_normalize_and_2_4_prohibit` |
| 11 | unassigned (A.1) not prohibited | killed | `rfc_4518_2_3_normalize_and_2_4_prohibit` |
| 12 | private use (C.3) not prohibited | killed | the same |
| 13 | non-characters (C.4) not prohibited | killed | the same |
| 14 | C.8 not prohibited | **survived, equivalent** | see below |
| 15 | C.5 not prohibited | **survived, equivalent** | see below |
| 16 | the combining class fast path `c < 0x300` widened to `0x400` | killed | `nfkc_agrees_with_the_unicode_3_2_0_oracle` |
| 17 | Hangul decomposition: the trailing jamo test inverted | killed | the oracle |
| 18 | Hangul LV composes with the index-0 trailing jamo (U+11A7) | survived the first time; killed after `composition_is_blocked_by_an_equal_class_and_hangul_edges` was added | that test |
| 19 | canonical ordering removed | killed | the oracle, `rfc_4518_2_3_normalize_and_2_4_prohibit` |
| 20 | an equal combining class does not block composition | survived the first time; killed after the same test was added | that test |
| 21 | an adjacent starter pair can be blocked | killed | the oracle |
| 22 | decomposition fast path `c >= 0xA0` raised to `0xB0` | killed | the oracle |
| 23 | the range search treats the upper bound as exclusive | killed | `tables_agree_with_the_rfc_text`, `rfc_4518_2_2_map` |
| 24 | the pair search treats the lower bound as exclusive | killed | `tables_agree_with_the_rfc_text` |
| 25 | the space test `== 0x20` widened to `<= 0x20` | **survived, equivalent** | see below |
| 26 | LV test inverted in the Hangul composition | killed | the oracle |
| 27 | combining class of a code point without one is 1 | killed | the oracle |
| 28 | prohibit needs every code point to be prohibited (`any` as `all`) | killed | `rfc_4518_2_2_map`, `rfc_4518_2_6_1_examples` |
| 29 | `names::prepared` reports a prohibited value as `Unsupported` | killed | `attribute_values_are_prepared_as_stored_values` |
| 30 | prepared strings compared for inequality | killed | `chain::issuer_must_equal_the_working_issuer_name` and the names tests |
| 31 | UTF8String takes the ASCII-only path | killed | `chain::issuer_must_equal_the_working_issuer_name` (the non-ASCII issuer is now decided) |

## Survivors argued equivalent

- **14, C.8.** Every code point of Table C.8 is removed before step 4 can see it: U+0340 and U+0341 are canonical singleton
  decompositions that step 3 replaces (`a` + U+0340 prepares to U+00E0, asserted in
  `rfc_4518_2_3_normalize_and_2_4_prohibit`), and U+200E, U+200F, U+202A to U+202E and U+206A to U+206F are mapped to
  nothing by step 2. The table is kept because RFC 4518 2.4 names it; the check cannot change a result.
- **15, C.5.** A Rust `str` cannot hold a surrogate code point, so the test never matches.
- **25, `<= 0x20`.** Step 2 leaves no code point below U+0020 in the string (the controls are dropped, TAB to CR and NEL become
  SPACE), so `== 0x20` and `<= 0x20` select the same code points.

The two tests that cannot fail for 14 and 15 (the tables are consulted but cannot change an outcome) are not counted as
evidence for those rows of the RFC; the evidence for the tables is the comparison with the RFC text and with Python's
`stringprep` (`docs/notes/oracles.md`).
