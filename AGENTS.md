# Instructions for coding agents

`certpath` is a Rust library crate (edition 2024, MSRV 1.85): a first-party RFC 5280 section 6 certification path
validator with **no third-party dependency of any kind, dev-dependencies included**. `PLAN.md` is the scope and the
ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md` the specification spine.
This file takes precedence over `D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding
modules.

Status (2026-12-04): the spine plus milestones M1 to M5 in part are built: `validate` runs RFC 5280 6.1.3 (a) and 6.1.4
(k) to (o), 6.1.5 (f) over a caller-supplied path with the caller's verifier and revocation lookup. Policy processing
(RFC 9618 graph, `src/policy.rs`) is built. Hostname verification (RFC 9525, `src/hostname.rs`) is built; the RFC 4518 string preparation for `PrintableString` and `UTF8String` names is (`src/names/prep.rs`, Unicode 3.2.0 data from `tools/gen_unidata.py`); `ROADMAP.md` marks
exactly which rows are `[ok]`. A path that carries an extension whose processing is not built is refused, never accepted.

The crate is a no-I/O core. The caller supplies the certificates, the trust anchors, the validation time, the policy
inputs, the revocation answers and the signature verifier. Sockets, clocks, files, certificate stores and the fetching of
certificates, CRLs and OCSP responses stay out of the core; the pure search for a path (`src/path_build.rs`, RFC 4158, owner
goal 2026-12-05) is in it.

## Commands

Run from this directory (or the worktree that holds it), never from `D:\code`. The siblings `x509kit` and `berkit`
must be checked out beside this repository (`../x509kit`, `../berkit`; in a worktree outside `D:/code`, beside the
worktree), as `.github/workflows/ci.yml` lays them out:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
    cargo build                  # the no_std build
    cargo +1.85 build            # the MSRV build

The tlskit adapter and the real-signature tests are a separate package, `extras/certpath-tlskit` (it needs `../tlskit`
beside this repository too, and `../cryptokit`, which `tlskit` depends on): run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test`
from that directory. The network half of revocation checking is another, `extras/certpath-fetch` (an HTTP/1.1 client over
`std`, CRL and OCSP fetching, `fetch_and_check`; `docs/notes/fetch.md`): the same three commands, `RUSTDOCFLAGS="-D warnings"
cargo doc --no-deps` and `cargo +1.85 build`, and the same again with `--features https` (tlskit over the same `TcpStream`).
Its tests run loopback servers on `std` and reach no network; the one that needs a live OpenSSL responder is `#[ignore]`d.
The command line is a third extras package, `extras/certpath-cli` (`docs/cli.md`; the binary `certpath`): the same commands plus
`cargo test --features fetch` and `cargo clippy --all-targets --features fetch -- -D warnings`, and `cargo +1.85 build`; its CI is
`.github/workflows/ci-cli.yml`. It may name `certpath`, `certpath-tlskit`, `certpath-fetch` (feature `fetch`), `x509kit`, `berkit` and
`pemkit`, by path (`tests/nostd.rs` checks).
NIST PKITS runs only with `CERTPATH_PKITS_DIR` set to the extracted corpus (see
`tests/support/pkits.rs`); `CERTPATH_PKITS_REQUIRED=1` turns a missing corpus into a failure.

## Invariants

1. **First-party only (owner, 2026-12-04).** The core crate's `[dependencies]` hold one path dependency, the sibling
   `x509kit` (which brings `berkit`), and nothing else, `[dev-dependencies]` included; it does **not** depend on
   `tlskit`. The adapter package `extras/certpath-tlskit` may name only `certpath`, `x509kit` and `tlskit`, and
   `extras/certpath-fetch` only these and `berkit`, `tlskit-io` and, in tests, `certpath-tlskit`
   (`tests/nostd.rs::manifest_has_no_third_party_dependency` checks all three manifests). No ASN.1 codec, hash or
   big-integer code is written here: DER is `berkit`, certificate fields are `x509kit`, signatures are the caller's
   verifier.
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
8. **Scope is section 6.** No maximal X.509 parser, no certificate store, no cryptography. Path building is the one
   addition (owner goal 2026-12-05): `path_build` is pure (no I/O, no store, no fetch), treats its pool as untrusted data
   that is never an anchor, and hands every candidate path to the caller's validation; where certificates come from is
   `extras/certpath-fetch`. `PLAN.md` lists what is deliberately not built and why.
9. **The name is not cleared to publish.** `publish = false` stays until `ROADMAP.md` D11 is decided.
10. **No third-party peer exists in the dev set.** Conformance evidence is NIST PKITS, x509-limbo, RFC 5280 appendix C
    and the crate's own constructed paths. Say so in a note rather than claiming interoperability.

## Rules

- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message; the first-party siblings are the only allowed ones.
- `D:\code\berkit`, `D:\code\x509kit` and `D:\code\tlskit` are other agents' trees: read them, never edit or commit
  there. A defect in one is a precise request in the report, not a patch here.
- `ROADMAP.md` carries the matrix; keep the owner decisions below it as prose, not as table rows.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
