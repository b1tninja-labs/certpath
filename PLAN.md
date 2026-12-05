# certpath: RFC 5280 path validation, built from the specifications

Status (2026-12-04): **M1 to M5 in part are built.** `ROADMAP.md` holds the rows; the `[ok]` ones each have a test that
fails when the behaviour regresses (mutation-checked, `docs/notes/robustness.md`). `validate` checks the signature
through the caller's verifier, the validity period, revocation status from the caller, issuer chaining, basic
constraints, path length, key usage and critical extensions. Policy processing (M7) is built (RFC 9618 graph). Hostname verification (M9) is built. The RFC 4518 string preparation for `PrintableString` and `UTF8String` names is built (Unicode 3.2.0). Not built: limbo and Wycheproof (M10). An extension
whose processing is not built refuses the path rather than being ignored.

## The idea

The portfolio needs a Rust certification path validator for `tlskit`'s command-line tool and for `rdpkit`'s `X509Trust`.
`tlskit` parses no X.509 and verifies no certificate chain by design (its `Authenticator` is the caller's), and
`pkix` is Python. `certpath` is the missing Rust piece, scoped as `pkix` is: **RFC 5280 section 6 and nothing else.**

**Owner rules (2026-12-04):** first-party code only, no third-party dependency; path dependencies on sibling first-party
crates are allowed (`x509kit` for certificate fields, which brings `berkit` for DER; `tlskit` for signature arithmetic, in the adapter package only); `unsafe`
forbidden; `no_std` plus `alloc` for the core. Facts come from the specifications through `primarysource`.

## Scope

In:

- The section 6.1 algorithm (inputs, initialization, basic certificate processing, preparation for the next
  certificate, wrap-up, outputs) over a path the caller supplies, ordered from the certificate issued by the anchor to
  the target.
- Trust anchor information as four values or taken from a certificate (RFC 5280 section 6.1.1 (d)); anchors are inputs.
- The validation time as an input. There is no clock in the crate.
- Signature checking through a **caller-supplied verifier trait** (`SignatureVerifier`). The `tlskit::sigverify`-backed
  adapter is the separate package `extras/certpath-tlskit` (D4 answered below), not the design: `sigverify` is shaped for TLS signature schemes and cannot express every X.509 algorithm
  (`ROADMAP.md` D4, `docs/notes/signature-delegation.md`).
- Issuer and subject chaining by name comparison (RFC 5280 section 7.1: DN matching with the RFC 4518 string
  preparation, section 7.3 for domainComponent, and the RFC 9549 forms for DNS names and email).
- Validity period (RFC 5280 section 4.1.2.5), basic constraints and path length, key usage (keyCertSign for CAs),
  critical extension handling, trust anchor handling.
- Name constraints for directoryName, dNSName, rfc822Name, uniformResourceIdentifier and iPAddress, with the self-issued
  rule; other forms are rejected when a critical constraint names them.
- Policy processing: certificate policies, policy mappings, policy constraints, inhibit anyPolicy, with the
  **valid_policy_graph of RFC 9618** and its `user_constrained_policy_set` output, each step of RFC 5280 6.1.2 to 6.1.5 a
  separate row.
- Revocation as **data the caller gives**: a trait answering revoked, not revoked or unknown per certificate, with
  the noRevAvail and ocsp-nocheck skip of RFC 9608.
- Optional, opt-in purpose checks (extended key usage) that are not part of section 6 (`pkix` treats them the same).
- Hostname verification of a leaf against a server name (RFC 9525 section 6): DNS-ID and IP-ID first, SRV-ID and URI-ID
  later, never the Common Name.
- Typed, input-free errors that name the step and the path index.

Out, deliberately, with the reason:

| Not built | Reason |
|---|---|
| A maximal X.509 parser | `x509kit` reads the certificate fields and decodes the extensions; certpath adds none (D2 answered: the decoders live in x509kit). |
| Own cryptography | The portfolio's primitives are in `tlskit`; the verifier trait keeps `certpath` free of them. |
| AIA fetching | RFC 5280 section 6.1 says the procedure for obtaining the path is outside its scope; the caller supplies the path. The pure search for one (`path_build`, RFC 4158) was added 2026-12-05 by owner goal; fetching `caIssuers` is `extras/certpath-fetch`. |
| CRL and OCSP parsing, fetching and validation (section 6.3) | Revocation inputs are the caller's; building a CRL checker doubles the project. RFC 10007 matters to whoever builds one. |
| The RFC 5280 valid_policy_tree | RFC 9618 section 5.6 deprecates it: its size is exponential, the source of CVE-2023-0464 and CVE-2023-23524. |
| IDNA conversion | Certificates hold A-labels (RFC 9549 section 2.3); the caller supplies A-labels (D9). |
| A certificate store or a clock | Anchors and time are inputs (RFC 5280 section 6.1.1). |
| Profile conformance checks (section 4 and 5 lints) | RFC 5280 section 6.1 paragraph 3 recommends against putting them in the algorithm. |
| Trust-store policy (CA/B Forum, EKU profiles, SCT) | Not RFC 5280; a caller policy layer, if ever. |
| Anchor-embedded constraints by default | RFC 5280 section 6.2 and RFC 6818 section 4 leave them to the implementation; mapped only on request. |

## Design

**Sans-I/O.** `validate(path, anchor, inputs, &dyn Verifier, &dyn Revocation) -> Result<Output, Error>` is the shape the
rows build toward; the names are not fixed. The state variables of 6.1.2 live in one explicit struct so each step row
is a function on that struct, testable in isolation.

**Borrowing.** The certificate view borrows the caller's DER through `x509kit`; the exact `tbsCertificate` octets
are what the verifier receives, so nothing is re-encoded.

**Fail closed.** Unknown is not valid: an unsupported algorithm, an undecodable critical extension, an unknown
revocation answer and an unconstrainable name form are failures, each distinct.

**Bounded work.** The path length, the SAN count, the subtree count and the policy graph all have explicit bounds
(`robustness` rows), because RFC 9618's motivating failure was unbounded policy growth.

## D4 answered: the adapter is a separate package

PORTFOLIO (2026-12-04) fixes that certpath must not depend on tlskit. Two homes were weighed: a Cargo workspace member
`certpath-tlskit` in this repository, or a package under `extras/` with its own empty `[workspace]` table. The first
makes the workspace's lockfile resolve tlskit (and its workspace) for every build of the core crate, so every CI job and
every contributor would need a tlskit checkout, and a private one. The second keeps the core's dependency graph at
`x509kit` and `berkit`: `extras/certpath-tlskit` is a package of its own that depends on `certpath` (`../..`), `tlskit`
(`../../../tlskit`) and `x509kit`; it is built and tested by its own CI job and its manifest is checked by
`tests/nostd.rs::manifest_has_no_third_party_dependency`. It maps the X.509 signature algorithm identifiers that
`sigverify` can verify (RSA PKCS#1 v1.5 with SHA-256, 384, 512; ECDSA with SHA-256 and SHA-384; SHA-1 only with
`allow_legacy`) onto TLS signature schemes and reports the rest, including RSASSA-PSS (its parameters are not read),
Ed25519, P-521 and DSA, as `Unsupported`.

## Ladder

Each milestone is a group of rows that can close together; the dependencies are written in the rows and checked.

1. **M0 Spine** (done): matrix, its check, sources, build constraints. Rows flip to `[ok]` only with a test that fails on regression; progress is in `ROADMAP.md`.
2. **M1 Reading**: path dependencies, certificate view, extension lookup, the eleven extension decoders.
   Blocked on D1 (siblings must be committed).
3. **M2 Inputs and trust anchors**: path input, time, anchors, initial policy and name inputs, state variables.
4. **M3 Name comparison**: attribute preparation (needs D3), DN match, self-issued, dNSName, rfc822Name, URI host, IP.
5. **M4 Basic certificate processing**: validity, verifier trait, signature step, key handoff, issuer chaining,
   revocation input.
6. **M5 CA constraints and key usage**: basic constraints, path length, keyCertSign, opt-in purpose.
7. **M6 Name constraints**: state, intersection, union, per-form matching, unsupported forms.
8. **M7 Policy processing**: the graph, 6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j), 6.1.5 (a), (b), (g).
9. **M8 Critical extensions and results**: recognised set, 6.1.4 (o) and 6.1.5 (f), typed errors, outputs, the
   entry point.
10. **M9 Hostname verification**: RFC 9525 section 6.
11. **M10 Conformance and hardening**: tlskit adapter, RFC 5280 appendix C path, NIST PKITS, x509-limbo, Wycheproof
    (signature files only), mutation sweeps, cost bounds, second reader.

M3 depends on D3 (Unicode data), M1 and M10's adapter on D1 and D4. M2, M4 (without the adapter), M5, M7 and M9 can
start once M1 exists.

## Test strategy

- **Specification vectors:** RFC 5280 appendix C.1 and C.2 (a minimal path; the text was read to the heading level
  only, the hex dumps are unread); the RFC 9618 figures as graph shapes; the RFC 4518 and RFC 9525 examples.
- **NIST PKITS** (the standard X.509 path validation suite): `pkix` already runs it (247 cases, from its own record).
  Availability: the CSRC project page lists the suite and states the material is public domain; `pkix` recorded the
  1.0.1 archive sizes and hashes. PKITS predates RFC 9549 and RFC 9618, so expected results are per RFC 5280 as
  published; where the two disagree the row says so. The `nist_*` tools could not search it (corpus index schema
  mismatch), so section-level facts about PKITS are unverified here.
- **x509-limbo** (C2SP, Apache-2.0): one `limbo.json` with a schema; planned as a vectors source after the path
  rows exist. Its testcase count and schema fields were not read (the README summary did not state them).
- **Wycheproof** has no path-validation vectors. Only the signature files apply, through the adapter, and `tlskit`
  already runs them against its own primitives.
- **Mutation sweeps** and cost bounds as in `tlskit`'s `tests/robustness.rs` model.
- **No third-party peer.** No OpenSSL, rustls or Go `crypto/x509` is in the dev set and none can be added. The crate
  proves agreement with the RFCs and the corpora, not interoperability with a deployed validator.
- **Break it once:** per `AGENTS.md`, each test is shown to fail when the behaviour is broken.

## Non-goals

I/O, sockets, a certificate parser beyond section 6's needs, CRL and OCSP processing, a certificate
store, a CLI, TLS, and any dependency that is not a first-party sibling. (Pure path building joined the core
on 2026-12-05 by owner goal; the CRL checker, the CLI and the fetching package also came later, each as its own package or module.)
