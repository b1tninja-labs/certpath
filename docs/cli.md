# The `certpath` command line

`extras/certpath-cli` is a detached package (its own empty `[workspace]`, like `certpath-tlskit` and `certpath-fetch`) that
builds one binary, `certpath`, over the core crate. It exists so that the validator is a tool as well as a library: point it
at files and read a verdict. It depends on `certpath`, `certpath-tlskit` (the real signature verifier, over tlskit),
`x509kit`, `berkit` and `pemkit`, all by relative path, and nothing from outside the first-party set. `publish = false`.

    cd extras/certpath-cli
    cargo build --release            # target/release/certpath
    cargo build --release --features fetch   # adds --fetch-crl, --fetch-ocsp and --fetch-issuers (network; off by default)

## Commands

    certpath validate --anchor FILE [options] CHAIN
    certpath hostname --cert FILE (NAME | --ip ADDR) [--no-wildcards]
    certpath anchors FILE...
    certpath help | --version

### `validate`

Runs RFC 5280 6.1 over a path built from the files, verifies every signature with the real verifier (`TlskitVerifier`:
RSA PKCS#1 and ECDSA with SHA-256, SHA-384 and SHA-512; SHA-1 only with `--allow-sha1`; RSASSA-PSS, EdDSA and DSA are
unsupported and give exit 3), optionally verifies a hostname, and prints a per-certificate step report and a verdict.

| Option | Meaning |
|---|---|
| `--anchor FILE` (repeat) | trust anchor certificates, PEM or DER. Required. Only a certificate's subject name and key are used; its own signature, validity and constraints are not examined (RFC 5280 6.2) |
| `--intermediate FILE` (repeat) | more certificates to build the path from |
| `--time RFC3339\|now` | the validation time (RFC 3339 `date-time`; default `now`, read from the operating system clock: the library reads none) |
| `--hostname NAME`, `--ip ADDR` | also verify the target's `subjectAltName` (RFC 9525); a name may be a U-label (IDNA2008), the subject common name is never used |
| `--no-wildcards` | do not consider wildcard identifiers (the default considers them; RFC 9525 6.3 leaves the choice to the caller) |
| `--policy OID` (repeat), `--explicit-policy` | the user-initial-policy-set and initial-explicit-policy of RFC 5280 6.1.1 |
| `--crl FILE` (repeat), `--ocsp FILE` (repeat) | revocation data read from files (below) |
| `--revocation hard\|soft\|off` | what to do about revocation (below) |
| `--ocsp-max-age SECS` | freshness window of an OCSP response without `nextUpdate` (otherwise such a response is refused) |
| `--strict-profile` | the opt-in profile checks of `certpath::profile` (off by default, because real certificates break them) |
| `--teletex latin1` | read `TeletexString` names as ISO 8859-1 (otherwise a comparison needing it is refused) |
| `--allow-sha1` | accept `sha1WithRSAEncryption` signatures (RFC 5280 appendix C needs it) |
| `--fetch-crl`, `--fetch-ocsp` | fetch revocation data; only in a build with `--features fetch` (below) |
| `--fetch-issuers` | complete the pool of intermediates from the `caIssuers` locations of certificates whose issuer is unknown; only in a build with `--features fetch` (below) |

**The chain file** holds the target (leaf) certificate first, as a TLS `certificate_list` does; any further certificates in it
are an unordered pool, as are the `--intermediate` files. The tool builds the path from the target upwards with
`certpath::path_build` (`docs/notes/pathbuild.md`): a depth-first search over the pool by the RFC 5280 7.1 name match **with
backtracking**, so where two pool certificates have the same subject a dead end is backed out of and the next is tried (before
2026-12-05 the first one won and the chain had to be given exactly). Key identifiers only order the candidates, an anchor is
tried before an intermediate, a certificate is never in the path twice (nor a name and key pair), and a certificate in the pool
that the path does not use is ignored. Every candidate path is validated (`certpath::validate`, with the revocation data), at
most 16 of them; the first that validates is the answer, and when none does the report is of the deepest failure. `-` reads the
chain from standard input. Anchors take precedence over the pool: a chain that carries its root still ends at the anchor you
named, and a certificate in the pool is never taken for an anchor. If the target is itself an anchor, or no issuer is found, or
the top of the chain is self-signed and not an anchor, or the search stopped at its budget (32 certificates deep, 4096 entered),
the verdict is `INVALID (no path)` with the reason.

**Revocation.** With no `--crl`, `--ocsp` or fetch option, revocation is not checked (the report says `not checked`). With any,
it is checked for every certificate of the path (`certpath::CrlChecker`), and missing or unusable information fails the path
(`Reason::RevocationUnknown`, exit 1): `--revocation hard` asks for that explicitly even with no data, `--revocation soft`
treats missing information as not revoked (a revocation is never softened), `--revocation off` ignores supplied data (with a
note). CRLs are by-CA CRLs (the CRL is signed by the key that signed the certificate; an indirect or delegated CRL issuer is
not given on the command line), complete and delta, chosen by `certpath::crl_select`. An OCSP response file is tried against
each certificate of the path with its issuer (the next certificate up, or the anchor): the first certificate it verifies for
gets the answer (signature, responder authority, `CertID`, window; nonce is not sent); a response that matches none is a note.
A CRL file may be PEM (`X509 CRL`) or DER; an OCSP response DER or PEM (`OCSP RESPONSE`, the OpenSSL label).

**Output.** On standard output: the time, the input counts, then per certificate (anchor side first) its subject, issuer,
serial, validity and signature algorithm and one line per step in the order `validate` runs them. A step is `pass`, `FAIL
<Reason>` or `not reached` (the validation stops at the first failure, so `pass` means "passed or nothing to check"). The
revocation line also shows the CRL or OCSP assessment. Then the policy sets, strict-profile warnings, the hostname line, notes
(files skipped, responses that matched nothing) and `verdict:`, one of `VALID`, `INVALID step=<Step> index=<n> reason=<Reason>`,
`INVALID (no path)`, `CANNOT DECIDE step=.. reason=..`. Names are RFC 4514 text with control characters escaped. Diagnostics
and usage errors go to standard error.

**Exit codes.** 0 valid; 1 invalid (a failed step, no path, a hostname that does not verify, an unreadable target certificate,
revocation information missing under the hard policy); 2 usage error or unusable input (unknown option, a file that cannot be
read or is too large, malformed PEM, a refused private key); 3 cannot decide: the verdict would need something not supported
(`SignatureUnsupported`, `NameComparisonUnsupported`, `NameConstraintUnsupported`, `UnsupportedExtension`). A definite failure
(a hostname that does not match) wins over 3.

### `hostname`

`certpath hostname --cert FILE NAME` checks the first certificate of FILE against NAME (or `--ip ADDR`): exit 0 when a
`subjectAltName` identifier matches, 1 when not (including a certificate with no `subjectAltName`), 2 for bad usage. No path
is validated.

### `anchors`

`certpath anchors FILE...` prints one line per certificate (subject, self-signed or not, validity, key algorithm identifier) and
a count; exit 1 if any certificate is unreadable.

## Bounds, and what is refused

- Public data only: a file whose text mentions a PEM private key block (`PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`,
  `ENCRYPTED PRIVATE KEY`) is refused before any parsing and nothing of it is printed (exit 2). A binary DER private key is not
  recognised as one; it fails as an unreadable certificate and is never printed either.
- At most 64 files, 4 MiB each, 128 objects per file, 512 objects in all; a chain of at most 32 certificates
  (`Inputs::max_path_len`). Every printed field is clipped to 200 characters, at most 20 notes, policies and warnings are listed.
- No input makes the program panic: truncations and bit flips of the fixture chains, CRLs and OCSP responses are swept in
  process under `catch_unwind` (`tests/hostile.rs`).

## `--features fetch`

Off by default; needs the network. `--fetch-crl` and `--fetch-ocsp` call `certpath-fetch` with its defaults: only globally
reachable addresses, bounded redirects, sizes and waits, plain HTTP (the `https` feature of certpath-fetch is not enabled
here), hard failure when information is missing unless `--revocation soft`. What it fetched is added to the files given and
checked the same way. `--fetch-issuers` fetches the `id-ad-caIssuers` locations (a DER certificate or a certs-only CMS message;
`ldap` and `ftp` locations are refused with their own reason) of the target and of what came back, for each certificate whose
issuer is neither an anchor nor in the files, and adds the certificates to the **pool only**: they are candidates for the path
search, never anchors, and every signature of the path is verified from the anchor you named. An indirect CRL fetched with
`--fetch-crl` is handed to the checker with a path to its issuer built from the same pool. Without the feature the options
are a usage error. The tests build the feature and run the same suite;
they reach no network (`docs/notes/fetch.md`: loopback servers are certpath-fetch's own tests).

## Not done

`explain REASON` (the `Reason` doc comments are the text; a table to print them is not written); indirect CRL issuers
from files (only the fetched ones are handled, above) and a trust anchor as `TrustAnchorInfo` (RFC 5914) on the command line
(the library has both); `--purpose`; a store of anchors (name the files); LDAP locations (`docs/notes/fetch.md`). The plan row text and the tests are in `ROADMAP.md` (M11, rows
`certpath-cli/*`); the mutants run are in `docs/notes/mutations-cli.md`.
