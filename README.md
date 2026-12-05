# certpath

A first-party Rust RFC 5280 section 6 certification path validator: no I/O, no third-party dependency, built on x509kit; the trust decision inputs (anchors, time, policy) are the caller's.

**Status (2026-12-04): the basic path checks, name constraints and policy processing are built.** `validate` runs RFC 5280
6.1.3 (a) (signature through the caller's verifier, validity at the caller's time, revocation status from the caller,
issuer chaining by the RFC 5280 7.1 name match) and 6.1.4 (k) to (o) (basic constraints, path length, keyCertSign,
critical extensions) over a caller-supplied path, and the certificate policy steps of RFC 5280 6.1.2 to 6.1.5 as RFC
9618 amends them (a valid_policy_graph, with the authority-constrained and user-constrained policy sets in the result). `PrintableString` and `UTF8String` names are compared with the RFC 4518 string preparation (Unicode 3.2.0 data); the optional
string types are `Unsupported`. An extension whose processing is not built
is refused, never accepted unprocessed. `ROADMAP.md` marks which obligations are `[ok]` (each with a test
that fails when the behaviour regresses) and which are still stubs. The one dependency is the sibling `x509kit`, by
relative path (`../x509kit`); the `tlskit` signature adapter is the separate package `extras/certpath-tlskit`.
`publish = false`.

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
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
    cargo build
    cargo +1.85 build

The siblings `x509kit` and `berkit` are checked out beside this repository, as `.github/workflows/ci.yml` does. The
adapter and its real-signature tests: `cd extras/certpath-tlskit && cargo test` (needs `../tlskit` beside this
repository). Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
