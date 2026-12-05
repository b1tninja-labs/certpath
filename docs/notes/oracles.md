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
| intermediate with a critical policyConstraints (requireExplicitPolicy 0), leaf without policies | OK (policy checking was not switched on: no `-policy_check`) | since M7 `Step::Policy`, `PolicyRequired` at the leaf: certpath always processes policy; the section below runs OpenSSL with `-policy_check` |

The policy row is a difference since M7 (policy processing is always on in certpath); the name constraint row is now an agreement. OpenSSL's `verify` checks neither names nor policies unless asked.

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

## Policy chains (OpenSSL 3.5.6 with `-policy_check`, M7)

`tests/data/chains/gen_policy.sh` (run in an empty scratch directory) built ten small chains with Git's OpenSSL 3.5.6: a
P-256 root; `same` (CA and leaf assert policy A), `map` (the CA asserts A and maps A to B, the leaf asserts B), `any` (the
CA asserts anyPolicy, the leaf A), `require` and `requirea` (the CA asserts A with requireExplicitPolicy 0; the leaf
asserts nothing, respectively A), `dup` (the CA lists A twice), and the two-CA chains `inhmap` (CA1 inhibitPolicyMapping 0,
CA2 maps A to B, leaf B) and `inhany` (CA1 inhibitAnyPolicy 0, CA2 anyPolicy, leaf A). Policies are
`1.3.6.1.4.1.99999.2.{1,2,3}`; certificates valid 2026 to 2036; the keys are discarded and the signatures are not
reproducible, so the committed `.der` files are the fixtures. `tests/data/chains/oracle-policy.txt` holds 44
`openssl verify -attime 1798761600 -policy_check` results (`-explicit_policy`, `-policy`, `-inhibit_any`, `-inhibit_map`
in several combinations), run once, outside any test. The test `policy::openssl_policy_chains_agree_with_the_oracle`
compares certpath's answer row by row.

- Agreement on every row where a policy is named or no explicit policy is required: `-policy A` accepts `same`, `map`, `any`,
  `requirea`; `-policy B` rejects them (the user policy is not in the authority set); `inhmap` and `inhany` reject with an
  explicit policy because the mapping is inhibited, respectively the anyPolicy certificate is ignored; `require` rejects
  (the leaf has no policy); `dup` is rejected by OpenSSL as an invalid policy extension (error 42) and by certpath as
  `DuplicatePolicy`.
- **Explicit policy with no `-policy` (investigated 2026-12-04; OpenSSL's behaviour, not a certpath defect).** With an
  explicit policy required (by `-explicit_policy`, or by the chain's own requireExplicitPolicy) and *no* `-policy`,
  OpenSSL rejects every chain ("no explicit policy", `User Policies: <empty>` printed), including `same`, where RFC 9618
  5.5 gives {A} for user-initial-policy-set any-policy (22 rows of `oracle-policy.txt`). RFC 5280 6.1.1 (c) says the
  user-initial-policy-set "contains the special value any-policy if the user is not concerned about certificate
  policy", and 9618 5.5 (g)(6) intersects only when the set "is not anyPolicy". Re-running the same chains with
  `-policy 2.5.29.32.0` (anyPolicy; `tests/data/chains/gen_policy_any.sh`, `oracle-policy-any.txt`, 24 rows, with
  `-explicit_policy` and with `-inhibit_any` and `-inhibit_map` where they matter) gives OpenSSL's verdict equal to the
  RFC 9618 5.5 answer on every row: `same`, `map`, `any`, `requirea` accepted, `require` (the leaf has no policy)
  rejected, `map` rejected under `-inhibit_map`, `any` under `-inhibit_any`, `inhmap` and `inhany` rejected under an
  explicit policy; `-policy_check -policy 2.5.29.32.0` alone accepts `requirea` and rejects `require`. So OpenSSL
  treats an absent user policy set as the empty set rather than as any-policy; the sentence "`-policy` left out" does
  not mean the RFC's any-policy. certpath's `UserPolicySet::Set(&[])` (an empty set accepts no policy) gives OpenSSL's
  verdict on all 22 rows. No code change. **Not established:** the OpenSSL source was not read here, so which
  function builds the empty set is unverified; the evidence is behavioural, from the 3.5.6 binary. The test
  `policy::openssl_policy_chains_agree_with_the_oracle` now requires, for those 22 rows, that `Any` gives the RFC
  answer and that the empty set gives OpenSSL's; `policy::openssl_names_any_policy_as_the_rfc_any_policy_set` compares
  the 24 anyPolicy rows with OpenSSL directly. Mutation: `UserPolicySet::Any` treated as the empty set fails both.

## Git's OpenSSL 3.5.6: hostname fixtures (M9, 2026-12-04)

`tests/data/chains/hostname/gen.sh` (run once in an empty scratch directory outside the repository, with the same
OpenSSL) made eight self-signed, non-CA P-256 certificates, each trusted by itself, with different `subjectAltName`
sets (`wild`: `*.example.com` and `example.org`; `partial`: `f*.example.net`; `ip`: 192.0.2.1 and 2001:db8::1; `cnonly`:
the subject CN `www.cn-only.example` and no extension; `cnsan`: a CN that differs from its one dNSName; `upper`:
`WWW.Example.COM`; `uri`: `sip://voice.college.example`; `wild2`: `*.*.example.com` and `a.*.example.org`). Keys were
discarded; the committed `hostname-*.der` files are the fixtures. `oracle.txt` holds `openssl verify -attime 1798761600
-CAfile <leaf> -verify_hostname <name> <leaf>` (and `-verify_ip`) for 19 cases, run once and never by a test.
`hostname::openssl_hostname_fixtures_agree_with_the_oracle` requires certpath's accept or reject to equal OpenSSL's, with
wildcards enabled, for all 19 except three, which are certpath refusing what OpenSSL accepts:

| Case | `openssl verify` | certpath |
|---|---|---|
| `*.example.com` against `www.example.com`; `example.org`; `EXAMPLE.ORG`; `WWW.Example.COM` against `www.example.com`; `other.example` against the `cnsan` certificate; IPs `192.0.2.1`, `2001:db8::1` and `2001:0db8:0:0:0:0:0:1` | OK | matched |
| `*.example.com` against `example.com` and `a.b.example.com`; `*.*.example.com` and `a.*.example.org` against `a.b.example.com` and `a.b.example.org`; the CN of `cnsan`; a `sip://` URI entry against a host name; IP `192.0.2.2`, `2001:db8::2`, and `::ffff:192.0.2.1` against `192.0.2.1` | hostname or IP mismatch | `Mismatch` |
| `f*.example.net` against `foo.example.net` and `f.example.net` | **OK** (partial-label wildcards are on by default) | **differs**: `Mismatch`; RFC 9525 6.3 ¶5 allows a wildcard only as the complete left-most label |
| the CN `www.cn-only.example` of a certificate with no `subjectAltName` | **OK** (falls back to the subject CN) | **differs**: `NoSubjectAltName`; RFC 9525 2 ¶9 forbids it |

OpenSSL is an oracle only; it is not a dependency and no test runs it.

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

