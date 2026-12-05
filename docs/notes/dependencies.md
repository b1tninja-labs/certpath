# Dependencies

Owner rule: no third-party dependency; path dependencies on first-party siblings are allowed (PORTFOLIO.md certpath row,
decision of 2026-12-04, recorded in the rows for x509kit, pemkit and certpath).

| Sibling | Role | Declared |
|---|---|---|
| `x509kit` (`D:/code/x509kit`, repository `b1tninja-labs/x509kit`, public) | certificate and extension reader; replaces `x509read` | core crate: `x509kit = { path = "../x509kit" }` |
| `berkit` (`D:/code/berkit/crates/berkit`, public) | DER reader | not named: x509kit declares `../berkit/crates/berkit`, so berkit is checked out beside both |
| `tlskit` (`D:/code/tlskit`, private) | signature arithmetic, via `sigverify` | `extras/certpath-tlskit`: `../../../tlskit`; and, behind the feature `https` only, `extras/certpath-fetch` (with `../../../tlskit/tlskit-io`) |
| `pemkit` | PEM and key containers | not used by certpath (no PEM is read); checked out in the extras CI job only because `tlskit`'s workspace members name it |

x509kit re-exports berkit's `BitString`, `ObjectIdentifier` and `Arc`, which is all certpath's interface needs; building an
`ObjectIdentifier` from bare octets needs berkit's `Mode`, so a caller that wants to do that adds berkit itself. The tests
decode a `SubjectPublicKeyInfo` or a name from DER instead.

## Layout

A fresh clone does not build until the siblings are beside it: `certpath/`, `x509kit/`, `berkit/` (and `tlskit/` for the
extras). `.github/workflows/ci.yml` checks them out that way in every job, with `working-directory: certpath`. In a git
worktree outside `D:/code` the siblings must be beside the worktree: this work built in `D:/temp/claude/wt/certpath-build`
with directory junctions `x509kit`, `berkit` and `tlskit` beside it pointing at `D:/code` (Cargo resolves `../x509kit` and,
from inside it, `../berkit/crates/berkit` through the junctions). `Cargo.lock` records `x509kit` and `berkit` as path
packages; a change in a sibling changes this crate's build, and the siblings' tests are not run from here.

`tests/nostd.rs::manifest_has_no_third_party_dependency` allows one dependency in the core manifest (`x509kit`, by path)
and three in the extras manifest (`certpath`, `x509kit`, `tlskit`, by path); `tests/build.rs` checks that the manifest names
the sibling by relative path, that it does not name `tlskit` or `berkit`, and that every CI job checks out both siblings.

## CI credentials

`x509kit` and `berkit` are public: no token. `tlskit` is private: the `extras` job reads the repository secret
`SIBLINGS_TOKEN` (a read-only token for `b1tninja-labs/tlskit`). **The owner creates it; this work created no secret.** Until it
exists the `extras` job fails at checkout and the other jobs are unaffected. tlskit's own workflows record that its public
siblings need no token.

## berkit named directly (2026-12-05)

`src/ocsp.rs` walks `OCSPResponse` DER, which x509kit has no public decoder for (its DER helpers are crate-private), so the
core manifest now names `berkit = { path = "../berkit/crates/berkit" }` beside `x509kit`. It is the same first-party sibling
x509kit already requires, so no checkout changes. `tests/nostd.rs` allows it and `tests/build.rs` requires the path. The
extras package is unaffected (it still names only `certpath`, `x509kit`, `tlskit`). A public `x509kit` OCSP decoder would let
this edge go; that is a request to x509kit's owner, not a patch here.

## `extras/certpath-fetch` (2026-12-05)

The network half of revocation checking (backlog B4, `docs/notes/fetch.md`) is a second extras package with its own empty
`[workspace]`. Its manifest names `certpath` (`../..`), `x509kit`, `berkit` (`../../../berkit/crates/berkit`), the optional `tlskit`
and `tlskit-io` (the feature `https`) and, as a dev-dependency only, `certpath-tlskit` (real signatures and digests in its tests),
all by path; `tests/nostd.rs::manifest_has_no_third_party_dependency` checks the three manifests. The CI jobs `extras_fetch`
and `extras_msrv` check out the same five siblings as the `extras` job. The core crate is unaffected: it has no I/O and does not
depend on the package (`certpath::crl_select`, the part of B4 that needs none, is in the core).
