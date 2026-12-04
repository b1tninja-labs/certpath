# certpath

A first-party Rust RFC 5280 section 6 certification path validator: no I/O, no third-party dependency, built on berkit
and x509read; the trust decision inputs (anchors, time, policy) are the caller's.

**Status: plan and spine only.** Nothing validates a path yet. The crate contains `name()`, a `no_std` skeleton and a
test suite whose job is to keep the plan honest: `ROADMAP.md` lists 111 obligations in 11 milestones, three are done
(the spine itself) and the other 108 are ignored test stubs. It has no dependency today; `berkit`, `x509read` and
`tlskit` are to be added as path dependencies once the siblings are committed (`ROADMAP.md` D1). `publish = false`.

## What it will be, and will not be

Will: RFC 5280 section 6.1 over a caller-supplied path, trust anchors and time as inputs, signatures through a
caller-supplied verifier, name constraints, policy processing as RFC 9618 specifies it, critical extensions, and
RFC 9525 hostname verification of a leaf. Will not: parse certificates beyond what that needs, build paths, fetch or
parse CRLs or OCSP responses, read a clock, or do cryptography. `PLAN.md` has the scope table with reasons.

## Read

- `PLAN.md`: scope, design, ladder, test strategy.
- `ROADMAP.md`: the obligation matrix and the owner decisions D1 to D11.
- `docs/sources.md`: which RFCs were read through `primarysource`, with their status and amendments.
- `docs/notes/`: one note per area read.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps
    cargo build
    cargo +1.85 build

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
