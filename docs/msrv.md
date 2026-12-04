# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- CI runs the tests on stable and `cargo build` plus `cargo test` on 1.85 so the claim is tested, not asserted.
  Edition 2024 syntax up to 1.85 only: no let-chains.
- `tests/nostd.rs::msrv_is_declared_consistently` fails when the manifest, `clippy.toml`, this file and the CI
  toolchain disagree.
- Raising the MSRV is a minor-version change at best, announced in the changelog, and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.
- `core::error::Error` is stable since Rust 1.81, below the MSRV.
- The `no_std` job in CI builds the library for `thumbv7em-none-eabi` and `x86_64-unknown-none` and greps `src` for
  `std::`, so an accidental `std` use fails there, not only in a downstream crate.
- The sibling path dependencies (`berkit`, `x509read`, `tlskit`) are declared with the same edition and MSRV;
  their MSRV may not exceed this one.
