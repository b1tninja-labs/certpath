# Mutation check of the conformance tests

Written 2026-12-04. Method: one textual mutant at a time, in the worktree, run with `cargo test --no-fail-fast` on the
named test binaries, an own `CARGO_TARGET_DIR` under `D:/temp`, a 120 s cap per mutant, the file restored after each
(`git status` clean of source changes after the run). The runner is a throwaway script outside the repository. A mutant
counts as killed when a named test fails. The tests are `conformance::rfc5280_appendix_c_minimal_path_validates`,
`conformance::limbo_cases_in_scope`, `robustness::mutation_sweep_fails_closed` (core crate) and
`appendix_c_path_with_real_rsa_sha1_signatures`, `limbo_cases_with_real_signatures`, the three tests of
`wycheproof.rs` (`extras/certpath-tlskit`).

**15 mutants defined, 16 runs. 12 are killed outright and W3 is killed after a test change; A8 and A9 each survive alone
and are killed together as one combined mutant (run 16).**

| # | Mutant | Result |
|---|---|---|
| A1 | `validity::check`: `notAfter` exclusive (`>` to `>=`) | killed by `rfc5280_appendix_c_minimal_path_validates` |
| A2 | `validity::check`: `notBefore` exclusive (`<` to `<=`) | killed by `rfc5280_appendix_c_minimal_path_validates` |
| A3 | `signature_step`: `Verdict::Rejected` passes | killed by `rfc5280_appendix_c_minimal_path_validates`, `mutation_sweep_fails_closed` |
| A4 | issuer name mismatch not an error | killed by `rfc5280_appendix_c_minimal_path_validates` |
| A5 | `basicConstraints` with `cA` FALSE accepted in an intermediate | killed by `limbo_cases_in_scope` (the Appendix C test fails the absent extension, not a FALSE `cA`) |
| A6 | `signature_step` returns `Ok` at once | killed by `rfc5280_appendix_c_minimal_path_validates`, `mutation_sweep_fails_closed` |
| A7 | name constraint check of 6.1.3 (b), (c) never run | killed by `limbo_cases_in_scope`, `mutation_sweep_fails_closed` (the sweep needs a corruption that ends at `NameConstraints/NameNotPermitted`; the first version of that assertion named only the step, was satisfied by a corrupted extension and did not kill A7: the reason was added) |
| A8 | 6.1.3 (f) (`explicit_policy` zero and graph NULL) never fails | survived alone |
| A9 | outcome check (`explicit_policy` zero and empty user-constrained set) never fails | survived alone |
| A8+A9 | both of the above | killed by `mutation_sweep_fails_closed` (no corruption ends at `Policy/PolicyRequired`). Each check is the other's backstop for these paths, so neither is observable alone; the policy rows' own tests kill them separately (`docs/notes/robustness.md`) |
| H1 | the harness's host name check always true | killed by `limbo_cases_in_scope` (118 of 493 failing cases of the extract end there) |
| W1 | adapter: a failed verification (`DecryptError`, `BadCertificate`) answers `Accepted` | killed by `appendix_c_path_with_real_rsa_sha1_signatures`, `limbo_cases_with_real_signatures`, `rsa_pkcs1_signatures_through_the_adapter`, `ecdsa_signatures_through_the_adapter` |
| W2 | adapter: `sha256WithRSAEncryption` mapped to the SHA-384 scheme | killed by `rsa_pkcs1_signatures_through_the_adapter` |
| W3 | adapter: the SHA-1 identifier no longer waits for `allow_legacy` | first run SURVIVED (tlskit's own `sigverify::Policy` refuses SHA-1 under the strict switch, so the outcome is the same); killed after `appendix_c.rs` asserted `scheme_of(sha1, false)` is `None` and `scheme_of(sha1, true)` is `Some`: `appendix_c_path_with_real_rsa_sha1_signatures` |
| W4 | adapter: `ecdsa-with-SHA256` mapped to the P-384 scheme | killed by `ecdsa_signatures_through_the_adapter`, `files_the_adapter_cannot_express_are_never_accepted` |
| W5 | adapter: `id-RSASSA-PSS` mapped to a PKCS#1 scheme | killed by `files_the_adapter_cannot_express_are_never_accepted` (the vectors answer `Rejected` instead of `Unsupported`) |

Not mutated: `tlskit` (`sigverify`, read only here), the harness's path building (a defect there shows as a changed
divergence set, which `limbo_cases_in_scope` pins exactly), and the Appendix C converter (its own assertions and the
signature verification are the check).
