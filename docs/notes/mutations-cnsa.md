# Mutants of the algorithm profile (2026-12-06)

One at a time, `cargo test --test algorithm_profile --test ocsp --test profile`, 120 s cap, file restored. 22 mutants, 21 killed, 1 survivor (equivalent).

| Mutant | Killed by |
|---|---|
| `Cnsa2` accepts any ML-DSA signature, not only ML-DSA-87 | `algorithm_profile::cnsa2_refuses_every_other_algorithm_with_a_typed_reason`, `the_profile_judges_the_signature_algorithm_and_key_directly` |
| an ML-KEM key allowed as an issuer; ML-KEM allowed in every certificate | the same, and `cnsa2_refuses_...` |
| `Cnsa1` ECDSA with SHA-512 (first run survived: no fixture; `p384_leaf_sha512` added) | `cnsa1_accepts_p384_with_sha384_and_rsa_3072_or_more_with_sha384` |
| `Cnsa1` RSA of 2048 bits allowed; any EC curve allowed; RSA with any hash | `cnsa1_accepts_...`, `crl_signatures_meet_the_profile_too` |
| `Cnsa2` allows HSS (first run survived: the anchor's key is refused first; the direct test with the RFC 9802 identifier was added) | `the_profile_judges_the_signature_algorithm_and_key_directly` |
| anchor key unchecked | `cnsa1_accepts_...`, `cnsa2_refuses_...`, `stateful_hash_based_signatures_are_only_in_the_firmware_signing_allowance` |
| the draft's certificate rules not applied | `cnsa2_applies_the_certificate_profile_of_the_draft` |
| a SHOULD finding of the draft refuses (first run survived: OpenSSL adds a key identifier; the leaf was remade with `subjectKeyIdentifier=none`) | `cnsa2_applies_the_certificate_profile_of_the_draft` |
| the certificate signature algorithm unchecked | `cnsa1_accepts_...`, `cnsa2_refuses_...` |
| CRL signature algorithm unchecked | `crl_signatures_meet_the_profile_too` |
| OCSP response signature algorithm unchecked; issuer key check inverted | `ocsp::the_algorithm_profile_is_off_by_default_and_judges_the_response_signature`, and every OCSP test for the inversion |
| delegated responder's signature algorithm unchecked; its key unchecked | `ocsp::the_algorithm_profile_judges_the_issuer_key_and_a_delegated_responders_certificate` |

**Survivor (equivalent).** The CRL signer's key check (`profile.check_key(&signer.key.spki, false)` in `crl.rs`) can be removed without a test failing: the signer's
key is always the key of the anchor or of a certificate of the issuer's path, both of which `validate` judges under the same inputs before the CRL is
read (`docs/notes/cnsa.md`). The check stays as depth.
