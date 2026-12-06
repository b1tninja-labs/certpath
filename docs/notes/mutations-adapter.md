# Mutations of the tlskit adapter

2026-12-04. Each mutant is one edit to `extras/certpath-tlskit/src/lib.rs`, applied alone, the test run with a 120 s cap, the
file restored (`git diff` clean afterwards). Tests: `extras/certpath-tlskit/tests/adapter.rs`
(`certpath-tlskit/adapter::tlskit_adapter_maps_x509_algorithms`, the mapping table and the refusals) and
`extras/certpath-tlskit/tests/wycheproof.rs` (`certpath-tlskit/wycheproof::*`, real vectors through the adapter).
Both are named by rows of `ROADMAP.md`, whose Test cell uses the `certpath-tlskit/<file>::<test>` form that
`tests/roadmap_rows.rs` reads from `extras/certpath-tlskit/tests`.

| Mutant | adapter test | wycheproof tests |
|---|---|---|
| `sha384WithRSAEncryption` names the SHA-256 scheme | killed | killed (`rsa_pkcs1_signatures_through_the_adapter`) |
| the `allow_legacy` gate on SHA-1 removed | killed | survives (no SHA-1 vector in the Wycheproof files used) |
| `ecdsa-with-SHA384` names the P-256 scheme | killed | killed (`ecdsa_signatures_through_the_adapter`) |
| `id-RSASSA-PSS` mapped to `rsa_pkcs1_sha256` | killed | killed (`files_the_adapter_cannot_express_are_never_accepted`) |
| `ecdsa-with-SHA512` mapped to the P-384 scheme | killed | killed (same) |
| `sha1WithRSAEncryption` names the SHA-256 scheme | killed | not run |
| `Policy.allow_legacy` always true | killed | not run |
| key kinds other than RSA and EC answer `Rejected` instead of `Unsupported` | killed | not run |
| a refusal by `sigverify` answers `Rejected` instead of `Unsupported` | killed | killed (same as above) |
| `DecryptError` and `BadCertificate` answer `Accepted` | killed | not run |
| an unreadable RSA key answers `Unsupported` instead of `Rejected` | killed | not run |
| an identifier with no scheme answers `Accepted` | killed | killed (same as above) |

The surviving mutant is the one the Wycheproof files cannot see; the adapter test names it (strict SHA-1 over the genuine
RFC 5280 C.1 signature is `Unsupported`, with `allow_legacy` it is `Accepted`).

What the adapter test records about the answers, found by running it: a mapped ECDSA identifier over a P-521 key whose
point is not on the curve is `Rejected` (the key cannot be used for a P-256 or P-384 scheme); the same identifier with
SHA-256 over a P-384 key is `Unsupported` (a hash weaker than the curve, 190 Wycheproof vectors say the same with real
points). The stand-in points of `adapter.rs` are on no curve; `wycheproof.rs` and `real.rs` carry the real ones.

## ML-DSA (2026-12-06)

Six more mutants of `extras/certpath-tlskit/src/lib.rs`, each applied alone, the tests of `extras/certpath-tlskit/tests/pq.rs` run with a 120 s cap, the file restored. All six killed.

| Mutant | Killed by |
|---|---|
| `id-ml-dsa-65` names the `mldsa87` scheme | `ml_dsa_signatures_verify_through_the_adapter` |
| `id-ml-dsa-87` names the `mldsa65` scheme | all three tests of `pq.rs` |
| ML-DSA verified under the TLS 1.2 rules (`sigverify` answers `illegal_parameter`, so `Unsupported`) | all three |
| a key of the wrong ML-DSA length answers `Unsupported` instead of `Rejected` | `ml_dsa_keys_that_cannot_be_used_are_refused_and_other_post_quantum_keys_are_unsupported` |
| the key octets are taken one octet short (`bytes[1..]`) | all three |
| every post-quantum key (an ML-KEM-1024 key included) is treated as an ML-DSA key | `ml_dsa_keys_that_cannot_be_used_are_refused_and_other_post_quantum_keys_are_unsupported` |
