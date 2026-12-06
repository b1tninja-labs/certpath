# Crate layout

A single crate: `Cargo.toml`, `src/`, `tests/`, `docs/`, plus three separate packages under `extras/`, each with its own
`Cargo.toml` and an empty `[workspace]`, so neither is a member of any workspace and the core crate never resolves what they
depend on: the adapter `extras/certpath-tlskit` (the verifier and digests over tlskit) and `extras/certpath-fetch` (the network
half of revocation checking: an HTTP/1.1 client, CRL and OCSP fetching, `fetch_and_check`; `docs/notes/fetch.md`), and `extras/certpath-cli` (the `certpath` command line over the core, the adapter and the siblings' readers; `docs/cli.md`). Their tests are
named in `ROADMAP.md` as `<package>/<file>::<test>` (`extras/<package>/tests/<file>.rs`); `tests/roadmap_rows.rs` reads them there.

- Library code lives under `src/`, one flat module per file. `lib.rs` holds the crate documentation, the module
  declarations and the re-exports; the crate is `#![no_std]` with `extern crate alloc`.
- `tools/` holds standard-library Python that is not part of the build: `gen_unidata.py` (regenerates `src/names/unidata.rs`, `--check`
  verifies it) and `nfkc_oracle.py` (writes `tests/data/nfkc-3.2.0-oracle.tsv`; `docs/notes/oracles.md`); `gen_idna_data.py` (regenerates
  `src/names/idna_data.rs` from a pinned Unicode release, `--check` verifies it, `--compare-rfc5892` and `--compare-iana` and
  `--oracle-unicodedata` are its checks; `docs/notes/idna.md`) with the one-off extracts `idna_oracle.py`, `idna_iana.py`,
  `idna_nfc_vectors.py` and `punycode_vectors.py` that wrote `tests/data/idna-*.tsv` and `tests/data/punycode-python-vectors.tsv`.
- Integration tests live in `tests/`, one file per module with the same name, and use only the public API. Unit tests
  sit beside the code in `#[cfg(test)]` modules (which may use `std`).
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- `ROADMAP.md` is the obligation matrix, `docs/sources.md` the specification spine, `docs/notes/<area>.md` the
  per-area reading record.
- Dependencies: the core crate has one, `x509kit` by relative path (`../x509kit`, which brings `berkit`), declared in
  `Cargo.toml`; `tlskit` appears only in `extras/certpath-tlskit` and, behind the feature `https`, in `extras/certpath-fetch`
  (`ROADMAP.md` D1 and D4, `docs/notes/dependencies.md`). CI builds both extras (`.github/workflows/ci.yml`, job `extras`).
- `tests/common/mod.rs` is shared test support (a small DER writer for certificates with chosen fields, verifiers that
  record or decide by table); `tests/support/pkits.rs` is the PKITS harness shared with the extras package; `tests/support/polcerts.rs`
  builds certificates with policy extensions (`policy`, `reader`, `result` and `robustness` tests);
  `tests/data/chains` holds the OpenSSL-built fixtures with their provenance (`docs/notes/oracles.md`); `tests/data/rfc5280` the two RFC 5280 appendix C certificates, `tests/data/limbo_*.tsv` the x509-limbo extract and its recorded divergences (`docs/notes/conformance.md`), `tests/support/limbo.rs` its harness (shared with `extras/certpath-tlskit`); `tools/` the two converters that produced those data (`python -I`, standard library only, not run by any test).

## Modules

Each module has a test file of the same name under `tests/`, whose stubs are named by the rows. Built so far: `reader`,
`inputs`, `anchor`, `names` (RFC 4518 preparation; `src/names/prep.rs` and the generated `src/names/unidata.rs`; IDNA2008, `src/names/idna.rs` with the generated `src/names/idna_data.rs`, tested by `tests/idna.rs`; URI and IRI normalization, `src/names/uri.rs`, tested by `tests/uri.rs`), `validity`, `sig`, `chain`, `revocation`, `crl`, `crl_select` (the CRL pointers of a certificate and the choice of CRLs from a pool; tests `tests/crl_select.rs`), `basic`, `usage`, `policy`, `critical` and
`result` (which holds `validate`); `oids` is x509kit's table, checked by a test; `ocsp` (the OCSP response checker; tests `tests/ocsp.rs`), `name_constraints` (its tests are `tests/nameconstraints.rs`: the matrix names tests `nameconstraints::...`) is built;
`hostname` is a stub only. Add a module by creating `src/<module>.rs`, declaring it in `lib.rs`, filling its stubs and
flipping its rows in the same change.

| Module | Role | Milestone |
|---|---|---|
| `reader` | certificate view over `x509kit`, extension lookup and decoders (x509kit's) | M1 |
| `oids` | the extension and algorithm OIDs the algorithm consults | M1 |
| `inputs`, `anchor` | the section 6.1.1 inputs, trust anchors, the 6.1.2 state | M2 |
| `names` | DN, dNSName, rfc822Name, URI host and IP comparison | M3 |
| `validity`, `sig`, `chain`, `revocation`, `crl` | 6.1.3 (a) and the key and issuer handoff; `crl` is the 6.3 CRL checker | M4 |
| `crl_select` | the URIs of `cRLDistributionPoints` and `freshestCRL`, the complete and delta CRL chosen from a pool of fetched ones, what is missing (RFC 5280 6.3.3 (a), 5.2.6); no I/O, the fetching is `extras/certpath-fetch` | M11 |
| `basic`, `usage` | CA constraints, path length, key usage, opt-in purpose | M5 |
| `name_constraints` | 4.2.1.10 with 6.1.3 (b), (c) and 6.1.4 (g) | M6 |
| `policy` | the RFC 9618 valid_policy_graph and the policy steps | M7 |
| `critical`, `result` | critical extensions, typed errors, outputs, the entry point | M8 |
| `hostname` | RFC 9525 section 6 | M9 |
| `trust_anchor_info` | RFC 5914 `TrustAnchorInfo`, `TrustAnchorChoice` and `TrustAnchorList` read from DER, `CertPathControls` mapped into the initial inputs and always enforced (`TrustAnchorInfo::anchor`; `docs/notes/trust-anchor-info.md`) | M11 |
| `path_build` | pure certification path building (RFC 4158): a depth-first search with backtracking over an untrusted pool, loop detection, key identifiers as hints, a work budget, the deepest failure; the caller's `try_path` validates (`docs/notes/pathbuild.md`) | M11 |
| `profile` | opt-in strict profile (`Inputs::strict_profile`): the `ub-*` upper bounds of the name attributes, AKI against the issuer SKI, and x509kit's profile lint over every certificate of the path with its mapping of findings to refusals and warnings (`profile::disposition`, `Inputs::profile_waived`; `names/transcode.rs` is the UCS-2, UCS-4 and Latin-1 Teletex transcoding of RFC 4518 2.1) | M11 |
| `conformance`, `robustness`, `build` | corpora, sweeps, bounds, dependency checks (tests only) | M10, M1 |

The test files `roadmap_rows`, `nostd`, `docs_sync` and `compliance_sync` are live spine tests (`compliance_sync` checks `docs/compliance/*.tsv`, the conformance matrix, against the suite); `profile` holds the tests of the strict profile and `trust_anchor_info` those of the RFC 5914 formats; `compliance` holds the tests the matrix added and the stubs of its open rows (`ROADMAP.md` M11); `smoke` is the scaffold's.

## Notes

Every file under `docs/notes` is listed here (`tests/docs_sync.rs` fails otherwise).

| Note | Area |
|---|---|
| `roadmap-rows.md` | what `projecthub` reads of the matrix, and what the matrix check enforces |
| `path-algorithm.md` | RFC 5280 section 6.1 as read, with the amendments that apply |
| `extensions.md` | extension decoding, critical processing, extended key usage |
| `names.md` | RFC 5280 section 7 and the string preparation problem |
| `idna.md` | IDNA2008 (RFC 3492, 5890 to 5893, 8753, 9233) and URI and IRI normalization (RFC 3986, 3987, RFC 5280 7.4): what was read, the Unicode release, the checks of the data, the choices |
| `nameconstraints.md` | RFC 5280 4.2.1.10 as amended by RFC 9549 |
| `policy.md` | the RFC 9618 graph against the RFC 5280 tree |
| `hostname.md` | RFC 9525 section 6 as read, the API and the choices made where the text leaves room |
| `signature-delegation.md` | the verifier trait and why `tlskit::sigverify` is an adapter |
| `dependencies.md` | the sibling crates, their state, and how they are declared |
| `results.md` | the error and output design |
| `conformance.md` | PKITS, x509-limbo, Wycheproof, RFC 5280 appendix C |
| `robustness.md` | the sweeps and bounds planned |
| `oracles.md` | the one-off OpenSSL runs behind the generated chains, and where certpath differs |
| `revocation.md` | CRL checking over caller-supplied CRLs, delta CRLs, the OCSP input records, the choices and gaps |
| `mutations-revocation.md` | the mutants run against the revocation tests, and what each did |
| `mutations-hostname.md` | the mutants run against the hostname tests, and what each did |
| `mutations-prep.md` | the mutants run against the string preparation and the DN comparison, and what each did |
| `mutations-idna.md` | the mutants run against the IDNA2008, URI normalization and name checks, and what each did |
| `mutations-adapter.md` | the mutants run against the tlskit adapter's mapping table and refusals |
| `mutations-conformance.md` | the mutants run against the conformance tests (Appendix C, x509-limbo, Wycheproof, the sweep), and what each did |
| `anchor-constraints.md` | RFC 5937 as the opt-in mapping of an anchor certificate's constraints into the initial inputs |
| `mutations-inputs.md` | the mutants run against the initial inputs, the anchor mapping, the step order, SmtpUTF8Mailbox, the cost bound and the hostile names |
| `ocsp.md` | RFC 6960 response checking: `src/ocsp.rs`, the choices and gaps |
| `mutations-ocsp.md` | the mutants run against the OCSP tests |
| `audit.md` | the 2026-12-04 mutation audit of the core crate and the adapter; its tests are `tests/audit.rs` and `extras/certpath-tlskit/tests/audit.rs` |
| `compliance.md` | the 2026-12-05 conformance matrix: how it was read, what it measured and what it found |
| `mutations-compliance.md` | the mutants run against the matrix tests and the sync checker, and what each did |
| `fetch.md` | CRL pointers and selection (`src/crl_select.rs`) and `extras/certpath-fetch`: the HTTP client, address policy, CRL and OCSP fetching, `fetch_and_check`, the choices and what was read |
| `mutations-fetch.md` | the mutants run against the selection, the HTTP client, the address policy, the CRL and OCSP fetching and `fetch_and_check`, and what each did |
| `mutations-legacy-strings.md` | the mutants run against the Teletex, BMP and Universal string names, the `ub-*` bounds and the key identifier checks |
| `packaging.md` | what `cargo package` ships and why, the path dependencies that must become version dependencies, the publish order across the repositories; `docs/publishing.md` is the crates.io setup |
| `mutations-cli.md` | the mutants run against the command line package (`extras/certpath-cli`): arguments, the files read, the report and the exit codes, and what each did |
| `profile.md` | the strict profile: why it is off by default (RFC 5280 6.1 paragraph 3), the three layers, the mapping of the 51 findings of x509kit's lint to fatal and warning, the waivers, the real certificates that trip each finding |
| `trust-anchor-info.md` | RFC 5914 read for `TrustAnchorInfo`, `TrustAnchorChoice` and `TrustAnchorList`: the syntax with its implicit tags, what is checked, how the controls map into the initial inputs, what is not built (CMS), the evidence |
| `second-reader.md` | RFC 5280 6.1.1 to 6.1.5 read again against the code, one row per step with a finding and live tests; checked by `conformance::second_reader_review_of_section_6_1` |
| `pathbuild.md` | RFC 4158 path building (`src/path_build.rs`): what was read, the search, the order, the loop rule, the work budget, what it does not do |
| `mutations-pathbuild.md` | the mutants run against path building, the CMS certs-only reader, the caIssuers fetching, the indirect CRL handling and the command line's use of the search, and what each did |
| `mutations-profile-ta.md` | the mutants run against the strict profile mapping, the trust anchor formats and the second reader checker, and what each did |
| `cnsa.md` | the algorithm profiles (`src/algorithm_profile.rs`): what CNSA 2.0 and CNSA 1.0 allow, where each rule was read, what the draft is and is not |
| `mutations-cnsa.md` | the mutants run against the algorithm profile tests |
