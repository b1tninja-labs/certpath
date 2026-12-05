# Mutation audit, 2026-12-04

A mutation pass over all of `src` of the core crate and over `extras/certpath-tlskit/src`. Existing killers: the 47 PKITS
cases (corpus extracted to a directory, `CERTPATH_PKITS_DIR` set and `CERTPATH_PKITS_REQUIRED=1`, so a missing corpus
fails instead of skipping), the OpenSSL-oracle chains of `tests/data/chains`, and the constructed paths of `tests/`. In
the adapter package, the real-signature tests (the PKITS pass needs the same variables).

## Method

One mutant at a time, applied to a copy of the worktree (this repository's `src` was never touched: `git diff src` is
empty), the whole suite run, the file restored byte for byte and compared. Harness `D:/temp/audit/mut.py` (outside every
repository, standard library only). Per mutant: `cargo test --no-run` (no cap beyond 900 s: a loaded machine compiles
slowly and that is not a hang), then `cargo test` with a **120 s cap** (a hang is killed and noted; none occurred). Own
`CARGO_TARGET_DIR` per worker under `D:/temp/audit`, `RUSTC_WRAPPER` empty. Siblings `../berkit`, `../x509kit` and
`../tlskit` are the checkouts beside the worktrees (not edited).

Operators: those of pemkit's `docs/notes/audit.md` (generated, seeded sample) plus about 140 hand-written mutants of the
semantics: the working-key handoff and parameters inheritance, the path-length arithmetic (6.1.4 (l), (m)), the
validity comparisons, the extension recognition table, the revocation index and time arguments, the issuer and subject
swapped, the signed octets, the name-preparation arms, the version rule, the adapter's scheme table and alert mapping.

Result: **core 258 mutants, 32 do not compile, 226 viable: 194 killed, 32 survived; adapter 38 mutants, 3 do not compile,
35 viable: 29 killed, 6 survived. Total viable 261.** Of the 38 survivors, 32 are killed by the tests added with this
audit and 6 are equivalent (argued below). False timeouts of a first, starved run were discarded and re-run; none remains.

| File | killed | survived | did not compile |
|---|---|---|---|
| `anchor.rs` | 1 | 0 | 0 |
| `basic.rs` | 19 | 5 | 5 |
| `chain.rs` | 2 | 0 | 0 |
| `critical.rs` | 24 | 0 | 4 |
| `inputs.rs` | 2 | 2 | 0 |
| `names.rs` | 58 | 17 | 8 |
| `reader.rs` | 10 | 0 | 5 |
| `result.rs` | 51 | 7 | 6 |
| `sig.rs` | 15 | 0 | 2 |
| `usage.rs` | 6 | 1 | 1 |
| `validity.rs` | 6 | 0 | 1 |
| adapter `lib.rs` | 29 | 6 | 3 |

`revocation.rs` and `lib.rs` offered no generated site and their one hand-written mutant did not compile.

## Survivors killed by a new test

`tests/audit.rs` (core) and `extras/certpath-tlskit/tests/audit.rs` (adapter):

| Mutant | Test |
|---|---|
| the error index of `EmptyPath`, `PathTooLong`, `DuplicateCertificate`, `PolicyProcessingNotBuilt` | `input_errors_carry_the_documented_step_and_index` |
| `DEFAULT_MAX_PATH_LEN` 31 and 33 | `the_default_path_bound_is_thirty_two_inclusive` |
| duplicate test by length, not content | `only_a_byte_identical_certificate_is_a_duplicate` |
| `MalformedSignature` reported as `SignatureRejected` | `a_signature_that_is_not_whole_octets_is_malformed` |
| the two `LookupError` arms exchanged | `an_intermediate_with_an_unreadable_extension_names_the_step_and_the_lookup_reason` |
| `other(a) && other(b)` as `\|\|`; text against an unknown type | `a_text_value_against_a_value_of_unknown_type_is_unsupported_not_a_mismatch`, `a_text_value_against_an_unknown_type_is_unsupported_at_the_name_level` |
| DC comparison with `\|\|` over `is_ascii` (this mutant no longer exists: the branch is `names::idna::domain_component_eq` since the IDNA2008 work, `mutations-idna.md`) | `a_dc_label_with_non_ascii_text_is_converted_by_idna2008_or_malformed` |
| `Malformed` as `Unsupported` for either value | `an_attribute_value_that_is_not_its_string_type_is_malformed_on_either_side` |
| control, space and case arms of `prepare_ascii` | `the_ascii_preparation_table_is_exact_for_every_ascii_octet` |
| RDN count test `!=` as `>` (an `Err` instead of a plain mismatch) | `a_shorter_name_never_compares_its_leading_values_against_a_longer_one` |
| target checked as an intermediate (and back) | `a_target_may_carry_name_constraints_and_an_intermediate_may_not` |
| `V1 \| V2` as `V1` | `a_version_two_intermediate_is_accepted_only_when_the_caller_vouches_for_it` |
| `any` as `all` over `extKeyUsage` | `the_purpose_check_needs_one_listed_purpose_not_all_of_them` |
| adapter: SHA-1 mapped without the switch, or any algorithm mapped with it | `sha1_is_mapped_only_with_the_legacy_switch_and_nothing_unknown_ever_is` |
| adapter: an unusable RSA key `Unsupported` instead of `Rejected` (x509kit refuses it, and sigverify refuses it) | `an_rsa_key_that_does_not_decode_rejects_and_is_not_unsupported`, `a_key_that_sigverify_cannot_use_rejects_and_is_not_unsupported` |

## Survivors that are equivalent

| Mutant | Argument |
|---|---|
| `names.rs` the range `A..=Z` as `A..=[` | `[` lower-cased is `[` |
| `names.rs` `0x20` as `0x21` in the map-to-space arm | a space then falls to the `_` arm and is pushed unchanged; the `0x21` it now maps is covered by the table test and is a different mutant |
| `names.rs` the vanish range `0x00..=0x08` widened to `0x09` | `0x09` is matched by the earlier arm `0x09..=0x0d` |
| `names.rs` `prefix_matches` first `Ok(false)` as `Ok(true)` | unreachable: both callers compare the RDN counts first |
| `names.rs` deleting the early return for an all-space value | the fall-through yields the same two spaces |
| `basic.rs` `unwrap_or(0)` as `unwrap_or(1)` | evaluated only when `usize::try_from(c)` is `Ok`, which the guard just established |
| adapter `scheme_of(oid, self.allow_legacy)` as `scheme_of(oid, true)` | the SHA-1 scheme then reaches `sigverify`, whose own policy (`allow_legacy`) refuses it, and the verdict is `Unsupported` as before; `scheme_of` itself is pinned by the test above |

## Requests

No defect in certpath, x509kit or berkit was found. One observation for `berkit`: `ObjectIdentifier::decode` takes a
`Mode` and ignores it (`_mode`), so a caller cannot tell that BER and DER decode alike.

## Not mutation-tested

`tests/roadmap_rows.rs` and `tests/docs_sync.rs`; the NIST PKITS corpus runs for the 47 cases it covers only, as
`conformance.md` states; policy, name constraints and hostname (stubs, no code).
