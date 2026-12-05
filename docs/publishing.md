# Publishing to crates.io

Nothing here has been run. The crate is not published, `publish = false` is still set in `Cargo.toml`, and `ROADMAP.md`
D11 (the name) is the owner's decision. This page prepares the setup so that a release is a tag push. It is adapted from
the template of the rdpkit session (`docs/publishing.md` and `.github/workflows/release.yml` there, read 2026-12-05).

Facts about Trusted Publishing come from the crates.io page <https://crates.io/docs/trusted-publishing> as the template
recorded them on 2026-12-05 (RFC 3691 is the design); not re-read for this page, so re-read it before relying on a detail.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## What is published from here

Only the core crate `certpath`. The three detached packages under `extras/` (`certpath-tlskit`, `certpath-fetch`,
`certpath-cli`) are not published by `release.yml`. They depend on `tlskit` (and `certpath-cli` on `pemkit` too), so each
can be published only after `tlskit` (and for `certpath-tlskit` also `certpath` itself) is on crates.io with a version the
extra can name; until then `cargo publish` on them fails by design. When that day comes each needs its own `release.yml`
copy in a repository of its own or a second workflow here with its own trusted-publisher entry (a crate has one entry per
workflow filename), and its path dependencies turned into version dependencies. `docs/notes/packaging.md` lists the
conversions and the order.

## Prerequisites (from the crates.io page)

- The crate must **already be published**. The first publish needs an API token, made by the owner, used once from a
  terminal with `cargo login`, never stored in a repository or given to an agent. Trusted Publishing is for every later
  release.
- You must be an owner of the crate on crates.io.
- The repository must be on GitHub.

## One-time setup, in order (the user's steps)

1. Check the name is still free (a public lookup: `https://crates.io/api/v1/crates/certpath` answers 404 when free;
   `ROADMAP.md` D11 names the lookup script). Names are first come.
2. Publish the dependencies first: `berkit` and `x509kit` must be on crates.io, and the two path dependencies in
   `Cargo.toml` (`berkit = { path = "../berkit/crates/berkit" }`, `x509kit = { path = "../x509kit" }`) must become version
   dependencies (`berkit = { version = "0.1", path = ... }` keeps the local build and names the registry version; see
   `docs/notes/packaging.md`). **The `publish` job fails until then, by design**: cargo refuses a package with a
   dependency that has no version.
3. `Cargo.toml` already carries `description`, `license`, `repository`, `readme`, `keywords`, `categories`, `include`,
   `version` and `rust-version`. Remove `publish = false` only when the owner says to publish.
4. `cargo package --list` from the crate directory: look at every file that would ship (expected list and sizes in
   `docs/notes/packaging.md`). With `publish = false` cargo refuses `cargo publish --dry-run`; the dry run is possible only
   after step 3's removal, on the owner's say.
5. The owner publishes version 0.1.0 once with an API token (`cargo login`, then `cargo publish`).
6. On crates.io: the crate's Settings, Trusted Publishing, Add, GitHub: repository owner `b1tninja-labs`, repository
   `certpath`, workflow filename `release.yml`, environment `release`.
7. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a deployment branch or tag
   rule. This is the human gate before any release.
8. Revoke the first API token on crates.io (Account Settings, API Tokens) once Trusted Publishing works.

## A release

Bump `version` in `Cargo.toml`, commit, tag `v<version>` and push the tag. `.github/workflows/release.yml` lays out
`certpath`, `x509kit` and `berkit` side by side (as `ci.yml` does), checks that the tag matches the version, runs the same
checks as `ci` (fmt, clippy, test, doc, `cargo package --list`), waits for the `release` environment approval, takes a
short-lived token from `rust-lang/crates-io-auth-action` and runs `cargo publish`. A published version cannot be deleted
from crates.io, only yanked, so the approval is the safety.

## Pinned actions

The workflow pins each action to the same commit as the template: `actions/checkout`
`d23441a48e516b6c34aea4fa41551a30e30af803` (v6), `rust-lang/crates-io-auth-action`
`3268eb413133e2960fa4ae0e963ca76380c54cd9` (v1.0.6) and `dtolnay/rust-toolchain`
`39008827e6b4319a349e9a42dfc90579dd25f1ca` (stable branch). They were not looked up again here. `ci.yml` is untouched and
still uses floating tags (`tests/build.rs` and `tests/nostd.rs` read it); `release.yml` is the only pinned workflow.

## The family

Every sibling crate needs its own copy of the workflow with `release.yml` as the workflow filename, and its own trusted
publisher entry. Order of publication across the repositories: `docs/notes/packaging.md`.

## Exact commands (prepared 2026-12-05, not run)

State: `berkit = { version = "0.1.0", path = ... }` and `x509kit = { version = "0.1.0", path = "../x509kit" }`; `publish = false`
is still set and is removed in a separate commit only when certpath's turn comes.

`cargo package` fails today only because `berkit` (and then `x509kit`) are not on crates.io. After `berkit` and `x509kit` 0.1.0 are
indexed: remove `publish = false`, commit, push, then from a clean checkout of `main`: `cargo package` and `cargo publish`.
The detached extras (`certpath-tlskit`, `certpath-fetch`, `certpath-cli`) are not published from here; they depend on `tlskit`.

## Status

Published on crates.io at 0.1.0 on 2026-12-05: certpath, with a trusted publisher entry (owner b1tninja-labs, workflow `release.yml`, environment `release`). A published version cannot be replaced: a change that should be released needs a version bump first, and a `v*` tag runs `release.yml` (the owner approves it as the `release` reviewer). The detached extras stay `publish = false`.
