# Dependencies

Owner rule: no third-party dependency; path dependencies on first-party siblings are allowed (PORTFOLIO.md certpath row,
2026-12-04).

| Sibling | Role | State on 2026-12-04 (read-only inspection) |
|---|---|---|
| `berkit` (`D:/code/berkit/crates/berkit`) | DER reader | committed; `no_std`, no allocation, workspace with edition 2024, MSRV 1.85, same lint table |
| `x509read` (`D:/code/berkit/crates/x509read`) | certificate field reader | **untracked** (`?? crates/x509read/`) with uncommitted ROADMAP and matrix edits by another agent; `no_std`; depends on `berkit` by path |
| `tlskit` (`D:/code/tlskit`, workspace root package `tlskit`) | signature arithmetic, via `sigverify` | committed, `no_std` plus alloc, `publish = false` |

## Why nothing is declared yet

1. `x509read` is not committed, so a fresh clone of `berkit` cannot supply it.
2. The scaffold's worktree for this spine lives under `D:/temp/claude/wt/`, so a `path = "../berkit/crates/x509read"` does
   not resolve there; the gates must pass in the worktree.
3. `python -m projecthub shells workspace --help` (read) describes a Python mechanism only: editable installs of a sibling
   so `pip install -e ".[dev]"` resolves it, with `--check` reporting siblings imported but undeclared. There is no Rust
   equivalent in the help text; a Rust path dependency is Cargo's own `path =` key.

The spine test `nostd::manifest_has_no_third_party_dependency` allows only `berkit`, `x509read` and `tlskit` by path, so adding
them later is a one-line change to the manifest and nothing else.

## When declared

```toml
[dependencies]
berkit = { path = "../berkit/crates/berkit" }
x509read = { path = "../berkit/crates/x509read" }
```

`tlskit` is added only with the adapter (D4). CI must check the siblings out beside this repository (`actions/checkout`
with `path:`); the three repositories each have an `origin` on github.com/b1tninja-labs (observed 2026-12-04, nothing pushed by this work), but `x509read` is not committed, so the checkout cannot work yet (D1). `Cargo.lock` then records the siblings
as path packages, and a sibling edit changes this crate's build: the siblings' tests are not run from here.
