# The matrix check

`tests/roadmap_rows.rs` reads the table in `ROADMAP.md` and fails when a row and the test suite disagree. It is
modelled on `tlskit`'s check of the same name (read-only).

Rules it enforces: every row has status `[ok]` or `[open]`; every test cell names `module::test_name` with a
`tests/<module>.rs` holding `fn test_name`; an `[open]` row's first test is `#[ignore = "not implemented ..."]`; an
`[ok]` row's tests are live; a test is named by one row; every `src/`, `docs/` or `tests/` path in backticks in an
Anchor cell exists; every ignored test under `tests/` is the first test of some open row (no orphan stubs); every row
ends with `Depends on:` naming tests that exist, are not its own, and sit in the same or an earlier `### M<n>` milestone.

## Differences from tlskit's check

- **Row ids.** `projecthub` derives an id with SHA-1; `tlskit` has its own `sha1` module, `certpath` has none and may
  add no dependency. The test file carries a std-only SHA-1 written from RFC 3174 section 4 (padding), 5 (functions
  and constants) and 6.1 (method 1), read through `rfc_read`, and checked against the RFC 3174 section 7.3 vectors
  (`abc`, the 448-bit message, one million `a`, and the 640-octet repeated pattern) plus the empty-string prefix
  `da39a3` that `tlskit`'s pinned test took from `projecthub`'s `hashlib` run. RFC 6234 updates RFC 3174 and was
  consulted for status only.
- **What is not verified.** `derived_id` was pinned to three values copied from `tlskit`'s test, which were computed
  with `projecthub` on 2026-12-04. `certpath`'s own 111 ids were not run through `projecthub`; `projecthub sync --check`
  does not know this project (tlskit's note says Rust projects are not in its Rust-owned list; not re-read; an `origin` remote is configured but no issues were filed), so nothing outside this test
  checks the grammar.
- **Dependencies and milestones** are checked here (tlskit does not): `projecthub` ignores `Depends on:` text and the
  `### M<n>` headings, which `tlskit` states in its note too.

## What `projecthub sync --check` reads (from tlskit's note, source read there on 2026-12-04; not re-read here)

- A table is any run of consecutive lines starting with `|` whose second line is a separator and whose header's first
  column is `Status` with an `Obligation` column.
- Status is `[ok]`, `[x]`, `[part]`, `[ ]`, `[no]`, `[open]` or `[unread]`; this crate uses `[ok]` and `[open]` only.
- Id: `<scope>.<slug>-<hex6>`; editing the first 80 normalised characters renames the row.
- One issue per open row. `Depends on:` text, milestone headings and the Anchor and Test cells are not read.

## Mutation checks (each applied once to the real files, the test run, the file restored; 2026-12-04)

| Mutation | Result |
|---|---|
| an M1 row depends on an M2 test (forward edge) | `roadmap_rows_match_the_test_suite` fails |
| a named test's function renamed | fails (missing test) |
| an open row's stub loses `#[ignore]` | fails (open but live) |
| two rows name one test | fails (shared test) |
| an Anchor names `docs/notes/nope.md` | fails (anchor path) |
| an unknown status `[wip]` | fails |
| an ignored stub that no row names | fails (orphan stub) |
| SHA-1 constant K(0) off by one | `sha1_matches_the_rfc_3174_vectors` fails |
| registry dependency added to the manifest | `manifest_has_no_third_party_dependency` fails |
| `clippy.toml` msrv 1.84 | `msrv_is_declared_consistently` fails |
| `use std::fmt::Debug` in `src/lib.rs` | the compiler refuses first (`no_std`); `std_paths` is exercised on strings in `library_source_names_no_std_path` |
| `RFC 9618` misspelt in `docs/sources.md` | `every_rfc_in_the_matrix_is_in_sources` fails |
| a note renamed in `docs/layout.md` | `every_note_is_listed_in_layout` fails |

## Tests of the extras packages

A test that needs `tlskit` or a socket cannot live in the core crate, so a Test cell may name it as `<package>/<file>::<test>`, which
`tests/roadmap_rows.rs` reads from `extras/<package>/tests/<file>.rs`. The packages are `certpath-tlskit` (the signature adapter) and
`certpath-fetch` (the network half of revocation checking, 2026-12-05); a prefix that is no package is a file of the core's `tests/`.
`roadmap_rows::member_qualified_tests_are_read_from_the_adapter_package` checks the lookup for both, and
`tests/compliance_sync.rs` reads the compliance tables' test cells the same way.
