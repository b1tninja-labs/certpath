# Oracles

Written 2026-12-04. certpath has no third-party peer in its dev set (`AGENTS.md` invariant 10), and none can be added.
Two tools were used **once, outside the repository, as oracles**, and their output was captured as data. Neither is a
dependency, and neither is run by any test.

## Git's OpenSSL 3.5.6

`C:\Program Files\Git\usr\bin\openssl.exe` (OpenSSL 3.5.6, 7 Apr 2026) generated the throwaway chains in
`tests/data/chains/*.der` with `tests/data/chains/gen.sh` (a P-256 root, a pathlen-0 CA, an unconstrained CA, CAs with
cA FALSE, no basicConstraints, no keyCertSign, a critical name constraint and a critical policy constraint, leaves
under each, a leaf with a critical and one with a non-critical unknown extension, a second root with the same subject
and another key, and an RSA-2048 root and leaf). ECDSA signatures are not deterministic, so re-running the script
gives different bytes: the committed `.der` files are the fixtures and the script is the record of how they were made.
Every certificate is valid 2026-01-01 to 2036-01-01, serial numbers and subjects are in the script, the keys were
discarded, and nothing in the files is a secret.

`tests/data/chains/oracle.txt` holds `openssl verify -attime 1798761600` (2027-01-01T00:00:00Z) for twelve paths, run
once. What each result established, and where certpath agrees or differs:

| Case | `openssl verify` | certpath |
|---|---|---|
| good chain, RSA chain, pathlen 0 with a leaf, non-critical unknown extension | OK | accepted |
| pathlen 0 with a CA below it | path length constraint exceeded | `PathLength` at index 1 |
| cA FALSE intermediate | invalid CA certificate | `BasicConstraints`, `NotCa` |
| intermediate without basicConstraints (a v3 certificate) | invalid CA certificate | the same |
| keyUsage without keyCertSign | invalid CA, key usage does not include certificate signing | `KeyUsage` |
| critical unknown extension in the leaf | unhandled critical extension | `Extensions` at the target |
| wrong root (same subject, other key) | unable to get local issuer certificate | `Signature`, `SignatureRejected` (certpath is not given a candidate set to search) |
| intermediate with a critical nameConstraints | OK | **refused** (`UnsupportedExtension`) until M6; since 2026-12-04 processed and **accepted**, as the oracle says (`tests/critical.rs`) |
| intermediate with a critical policyConstraints | OK | **refused**, `UnsupportedExtension`: policy processing is not built, and accepting the extension unprocessed would drop the check it carries |

The last row is a deliberate difference, not an agreement. That case holds no verdict about policies.

## Git's OpenSSL 3.5.6, name constraints (`nc`, 2026-12-04)

The same binary generated a second set, `tests/data/chains/nc-*.der`, with `tests/data/chains/gen-nc.sh` (run in an empty
directory outside the repository; the keys were discarded, the signatures differ on every run, so the `.der` files are the
fixtures). One root (`nc-root`), one CA (`nc-ca`) with a critical nameConstraints, and fourteen leaves issued by it, valid
2026-01-01 to 2036-01-01. The CA permits DNS `example.com`, IP `192.0.2.0/24`, email `example.com`, URI `.example.com` and
directoryName `C=US, O=Test`, and excludes DNS `bad.example.com` and IP `192.0.2.128/25`. Every leaf subject is under
`C=US, O=Test` except `nc-leaf-dn-other` (`C=DE`). `tests/data/chains/oracle-nc.txt` holds `openssl verify -attime 1798761600
-CAfile nc-root -untrusted nc-ca <leaf>` for each, run once, with OpenSSL's error code and text. `nameconstraints::
openssl_name_constraint_chains_agree_with_the_oracle` requires certpath's accept or reject to equal OpenSSL's for all 14:

| Leaf | `openssl verify` | certpath |
|---|---|---|
| `dns-ok` (`www.example.com`), `ip-ok` (192.0.2.5), `email-ok` (`user@example.com`), `uri-ok` (`http://a.example.com/x`), `nosan`, `dn-deep` (extra OU, within) | OK | accepted |
| `dns-other` (`www.example.net`), `ip-outside`, `email-sub` (`user@mail.example.com`: a host constraint is not a domain), `uri-bare` (`http://example.com/x` under `.example.com`), `dn-other` (`C=DE`) | error 47 permitted subtree violation | `NameConstraints`, index 1, `NameNotPermitted` |
| `dns-excluded` (`x.bad.example.com`), `ip-excluded` (192.0.2.200) | error 48 excluded subtree violation | `NameConstraints`, index 1, `NameExcluded` |
| `uri-ip` (`http://192.0.2.1/x`) | error 47 permitted subtree violation | `NameConstraints`, index 1, `NameMalformed` (RFC 5280 4.2.1.10 paragraph 6: reject; the reason is more specific) |

Known difference, not exercised by these fixtures: OpenSSL applies a subject `emailAddress` to rfc822Name constraints
whatever the subjectAltName holds; certpath applies it only when there is no subjectAltName, as RFC 5280 4.2.1.10
paragraph 9 words it (`docs/notes/nameconstraints.md`).

## NIST PKITS 1.0.1

Not an oracle but a corpus; see `docs/notes/conformance.md`.

## Git's OpenSSL 3.5.6: revocation fixtures

`tests/data/chains/crl/gen_crl.sh` (run once in an empty scratch directory outside the repository, with the same OpenSSL)
made a P-256 root, an intermediate that signs certificates and CRLs, a good leaf (serial 5), a revoked leaf (serial 6,
`keyCompromise`) and a leaf on hold (serial 7, `certificateHold`), the CRLs of both CAs (`openssl ca -gencrl`, lastUpdate
2026-11-01, nextUpdate 2027-11-01, with a key identifier and a CRL number), and `oracle.txt`, the output of `openssl verify
-attime ...` for nine combinations. Keys were discarded; the `.der` files are the fixtures; re-running gives other bytes.
**OpenSSL is an oracle only**: no test runs it. `tests/crl.rs::openssl_fixtures` stands in for the signature check with a
table of the signatures the files carry (the oracle verified them), so what it shows is that certpath reads OpenSSL's
CRL encoding and decides as `openssl verify` did:

| Case | `openssl verify` (2027-01-01 unless stated) | certpath |
|---|---|---|
| good leaf, `-crl_check_all`, both CRLs | OK | accepted |
| revoked leaf (keyCompromise), on hold (certificateHold) | `certificate revoked` at depth 0 | `Revocation`, index 1, `Revoked` |
| intermediate's CRL only, `-crl_check_all` | `unable to get certificate CRL` at depth 1 | `Revocation`, index 0, `RevocationUnknown` |
| no CRL, `-crl_check` | `unable to get certificate CRL` at depth 0 | `RevocationUnknown` (certpath checks every certificate of the path, so index 0) |
| time 2028-01-01 | `CRL has expired` at depths 0, 1 and 2 | `RevocationUnknown` at index 0 |
| `-crl_check` (leaf only), intermediate's CRL only | OK | **differs**: certpath has no leaf-only mode, it checks the whole path; the case is not mirrored |
| no checking requested | OK | **differs**: a caller that wants no checking passes `AssumeNotRevoked` |

OpenSSL's `-crl_check_all` also checks the trust anchor's own certificate (depth 2) and so needs the root's CRL at
time 2028; certpath's anchor is a name and a key and is never checked.

