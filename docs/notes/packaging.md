# Packaging for crates.io (prepared 2026-12-05, nothing published)

`publish = false` is unchanged. Owner request: prepare the core crate for a first release without publishing.

## What ships

`Cargo.toml` carries `include = ["/src/**", "/README.md", "/LICENSE", "/Cargo.toml"]`. `cargo package --list --allow-dirty`
(read 2026-12-05) lists 36 entries: the manifest, `Cargo.toml.orig`, `Cargo.lock` and `.cargo_vcs_info.json` that cargo
writes itself, `LICENSE`, `README.md`, and the 31 files under `src/`. Sizes of the working-tree files (CRLF on this
checkout; the tarball holds the committed LF form, a little smaller):

| Part | Bytes |
|---|---|
| `src/names/unidata.rs` (generated, RFC 4518 Unicode 3.2.0 data) | 278,547 |
| `src/names/idna_data.rs` (generated, IDNA2008 Unicode data) | 271,298 |
| the rest of `src/` (25 files, with the two unit-test modules `src/names/idna/tests.rs` and `src/names/prep/tests.rs`) | about 390,000 |
| `LICENSE`, `README.md`, `Cargo.toml` | 15,966 |
| total of the listed working files | 973,449 |
| estimated `.crate` (a gzip tar of the same list, made outside cargo) | about 233,000 |

The real `.crate` was not built: `cargo package` refuses (below). Nothing from `tests/` (the 3.9 MB `tests/data`, which holds the
PKITS extracts, the x509-limbo extract of 2.6 MB, the OpenSSL-built fixtures and the IDNA and NFKC oracle tables),
`docs/`, `extras/`, `tools/`, `.github/` or `PLAN.md`/`ROADMAP.md` ships; the grep for `tests/data`, `pkits`, `limbo`,
`tools/`, `docs/`, `extras/`, `.der` and `.tsv` over the list finds nothing.

Decisions:

- The generated tables `unidata.rs` and `idna_data.rs` are code the library compiles, so they ship. Their Python
  generators (`tools/gen_unidata.py`, `tools/gen_idna_data.py` and the one-off oracle extracts) stay out: a user of the
  crate does not regenerate them, and the repository is where `--check` runs. The `tools/` directory is not shipped.
- Consequence for the published crate: `cargo test` and the doc tests do not run from the unpacked package. The unit tests
  `src/names/prep/tests.rs` (`include_str!` of `tests/data/nfkc-3.2.0-oracle.tsv`) and the doc tests of `src/lib.rs` and
  `README.md` (which `include_bytes!` fixtures from `tests/data/chains`) need files that are not in the package; the evidence
  is the repository's CI. A reader who wants the tests clones the repository. If the owner wants `cargo test` to work from
  the package, the options are shipping `tests/data/nfkc-3.2.0-oracle.tsv` and the chains fixtures (about 0.3 MB) or gating
  those tests; not decided here.

## `cargo publish` and `cargo package` with `publish = false`

Both were tried on 2026-12-05 and both refuse, which is the intended safety, and `publish = false` was not removed, not even
temporarily:

- `cargo publish --dry-run`: "`certpath` cannot be published. `package.publish` must be set to `true` or a non-empty list".
- `cargo package`: "all dependencies must have a version requirement specified when packaging. dependency `berkit` does not
  specify a version". Only `cargo package --list` works, and it does not build the package, so the package build itself
  is unverified.

## Path dependencies that must become version dependencies

Not changed. When the dependencies are on crates.io, each `path` dependency gets a `version` next to it (cargo then uses the
path locally and the version in the package); a path-only dependency cannot be packaged.

| Package | Dependency | Now | Needs |
|---|---|---|---|
| certpath (core) | `berkit` | `path = "../berkit/crates/berkit"` | `version = "0.1"` beside the path, berkit published first |
| certpath (core) | `x509kit` | `path = "../x509kit"` | `version = "0.1"`, x509kit published first |
| x509kit | `berkit` | path | version (sibling repository, listed for the order) |
| pemkit | `berkit` | path | version |
| tlskit core | none | no dependency | nothing |
| tlskit-io | `tlskit` | `path = ".."` | version |
| tlskit-pki | `tlskit`, `pemkit`, `x509kit` | path | versions |
| tlskit-cli | `tlskit`, `tlskit-io`, `tlskit-pki` | path | versions |
| extras/certpath-tlskit | `certpath`, `tlskit`, `x509kit` | path | versions; needs `certpath` and `tlskit` published |
| extras/certpath-fetch | `certpath`, `berkit`, `x509kit`; optional `tlskit`, `tlskit-io`; dev `certpath-tlskit` | path | versions; the dev-dependency is dropped from the package, the optional ones must name versions |
| extras/certpath-cli | `certpath`, `x509kit`, `berkit`, `pemkit`, `certpath-tlskit`; optional `certpath-fetch` | path | versions |

The extras are detached packages (each with its own empty `[workspace]`) that are not published from this repository's
workflow (`docs/publishing.md`).

## Publish order across the repositories

Derived from the path dependencies above (the siblings' own sessions confirm theirs):

1. `berkit` (a workspace; `cargo publish -p berkit`), no dependencies.
2. `x509kit` and `pemkit` (each needs only berkit), in either order.
3. `certpath` (needs berkit and x509kit). `tlskit` core has no dependency and may go at any point, but is listed here
   because everything below needs it.
4. `tlskit-io` and `tlskit-pki` (tlskit, pemkit, x509kit), then `tlskit-cli`.
5. `certpath-tlskit` (certpath, tlskit, x509kit), then `certpath-fetch` (certpath, berkit, x509kit, with tlskit and
   tlskit-io behind the `https` feature), then `certpath-cli` (all of the above).

crates.io needs the dependency present in its index (a short wait after each publish) before the dependent publishes.

## Unverified

The Trusted Publishing details and the action pins are the template's, not re-read; the actual package build; whether
the names `certpath`, `certpath-tlskit`, `certpath-fetch` and `certpath-cli` are free (`ROADMAP.md` D11 and the lookup
script are the owner's).
