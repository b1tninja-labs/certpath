# certpath

A first-party Rust RFC 5280 section 6 certificate path validator: no I/O, no third-party dependency, built on berkit and x509read; the trust decision inputs (anchors, time, policy) are the caller's.

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add certpath    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
