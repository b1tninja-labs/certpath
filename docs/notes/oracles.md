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
| intermediate with a critical nameConstraints | OK | **refused**, `UnsupportedExtension`: name constraint processing is not built, and accepting the extension unprocessed would drop the check it carries |
| intermediate with a critical policyConstraints (requireExplicitPolicy 0), leaf without policies | OK (policy checking was not switched on: no `-policy_check`) | since M7 `Step::Policy`, `PolicyRequired` at the leaf: certpath always processes policy; the section below runs OpenSSL with `-policy_check` |

The name constraint row is a deliberate difference, not an agreement; the two cases hold no verdict about names or policies (OpenSSL's `verify` does not check them unless asked).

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
- **Difference, recorded and not resolved:** with an explicit policy required (by `-explicit_policy`, or by the chain's own
  requireExplicitPolicy) and *no* `-policy`, OpenSSL rejects every chain ("no explicit policy", an empty authority set is
  printed), including `same`, where RFC 9618 5.5 gives the user-constrained set {A} (user-initial-policy-set any-policy)
  and certpath accepts. NIST PKITS 4.8.1 test 1 (any-policy with initial-explicit-policy, expected valid) agrees with
  certpath, and certpath meets all of PKITS 4.8 to 4.12; the cause in OpenSSL was not investigated. The test does not
  compare those 22 rows with OpenSSL; it checks certpath against the RFC 9618 answer for each (`explicit_with_any_user_set`).

## NIST PKITS 1.0.1

Not an oracle but a corpus; see `docs/notes/conformance.md`.
