# Instructions for coding agents

`certpath` is a Rust library crate (edition 2024, MSRV 1.85): a first-party RFC 5280 section 6 certification path
validator with **no third-party dependency of any kind, dev-dependencies included**. `PLAN.md` is the scope and the
ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md` the specification spine.
This file takes precedence over `D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding
modules.

Status: plan and spine only. The scaffold's `name()` is the only code; every row of `ROADMAP.md` but the three spine
rows is an ignored stub.

The crate is a no-I/O core. The caller supplies the certificates, the trust anchors, the validation time, the policy
inputs, the revocation answers and the signature verifier. Sockets, clocks, files, certificate stores, path building
and CRL or OCSP fetching stay out of the core.

## Commands

Run from this directory (or the worktree that holds it), never from `D:\code`:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings
    cargo build                  # the no_std build
    cargo +1.85 build            # the MSRV build

## Invariants

1. **First-party only (owner, 2026-12-04).** `[dependencies]` and `[dev-dependencies]` hold nothing but path
   dependencies on the sibling first-party crates `berkit`, `x509read` and `tlskit`
   (`tests/nostd.rs::manifest_has_no_third_party_dependency` checks it). No ASN.1 codec, hash or big-integer code is
   written here: DER is `berkit`, certificate fields are `x509read`, signatures are the caller's verifier.
2. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`. A row is `[ok]` only
   when the tests it names exist and would fail if the behaviour regressed. Tests for unbuilt rows are
   `#[ignore = "not implemented: ..."]` stubs under `tests/`; fill them in, never delete them.
   `tests/roadmap_rows.rs` checks this, including that a row depends only on tests of the same or an earlier milestone.
3. **No RFC number, section, algorithm or code point from memory.** Read it through `primarysource` (`rfc_*`) and
   cite it in `docs/sources.md` in the same change. A claim you could not read is marked unverified. Check `rfc_info`
   for status and the `updated by` list before citing: RFC 5280 is amended by RFC 9618 (policy), 9549 (names), 9608,
   9925, 6818, 9598 and 10007, and `docs/sources.md` says which of them each row follows.
4. **Specification text is not held here.** Cite by reference. Test vectors from a specification's own examples are
   cited by section.
5. **Fail closed.** Any decode failure, unrecognised critical extension, unsupported algorithm or unknown revocation
   answer yields a typed `Error` and no usable output. Errors name a step and an index and never copy input.
6. **`unsafe` is forbidden** by the lint table; the crate is `no_std` with `alloc`. Do not use `std` in `src`.
7. **No clock, no network, no filesystem.** Time is an input. Trust anchors are inputs. Revocation answers are inputs.
8. **Scope is section 6.** No maximal X.509 parser, no path building, no CRL parsing, no certificate store, no
   cryptography. `PLAN.md` lists what is deliberately not built and why.
9. **The name is not cleared to publish.** `publish = false` stays until `ROADMAP.md` D11 is decided.
10. **No third-party peer exists in the dev set.** Conformance evidence is NIST PKITS, x509-limbo, RFC 5280 appendix C
    and the crate's own constructed paths. Say so in a note rather than claiming interoperability.

## Rules

- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message; the first-party siblings are the only allowed ones.
- `D:\code\berkit` is another agent's tree: read it, never edit or commit there.
- `ROADMAP.md` carries the matrix; keep the owner decisions below it as prose, not as table rows.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
