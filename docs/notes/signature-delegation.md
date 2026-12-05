# Signature verification is delegated

Read (source, read-only): `D:/code/tlskit/src/sigverify.rs` (public items only) and `D:/code/tlskit/Cargo.toml`.

## tlskit::sigverify today

`sigverify::verify(scheme, &PublicKeyMaterial, content, sig, version)` and `verify_with_policy(..., Policy)`. The scheme is a TLS
`SignatureScheme` code point (u16 newtype); `PublicKeyMaterial` is `Rsa { modulus, exponent }` or `Ec(uncompressed point)`.
Supported: RSA PKCS#1 v1.5 and PSS with SHA-2, ECDSA P-256 and P-384 with the matching hash; SHA-1 only under
`Policy::allow_legacy` and only in the TLS 1.2 mode; P-521, Ed25519 and Ed448 are recognised and `Unsupported`. Its errors
are TLS alerts (`Error::Alert`). `tlskit`'s own note (`docs/notes/sigverify.md`) states the helper was built for an
`Authenticator` and that the caller extracts the key.

## Mismatches with X.509 path validation

- X.509 names algorithms by OID with parameters (RSASSA-PSS-params, RFC 4055 family, not read); `sigverify` takes TLS code
  points, so an adapter must map `AlgorithmIdentifier` to a scheme and check the PSS parameters itself.
- The key is an SPKI, not `(n, e)` or a raw point; `berkit` DER decoding of the key is certpath's or the adapter's job.
- TLS 1.3 mode forbids SHA-1 and PKCS#1 v1.5; a path in an old PKI needs both. `Policy::allow_legacy` exists only for TLS 1.2.
  RFC 5280 appendix C's example certificates are RSA with SHA-1.
- The error type is an alert enumeration; the adapter maps it onto three outcomes.
- Unsupported: P-521, EdDSA, DSA (PKITS exercises DSA; `pkix` verifies it under a legacy policy).

## Decision (built 2026-12-04)

The core defines `SignatureVerifier` (one method, `verify(&SignatureRequest) -> Verdict` with `Accepted`, `Rejected` and
`Unsupported`) and carries no cryptography. The request holds the working key (`WorkingKey`: the SPKI as published, the
algorithm and the effective parameters after RFC 5280 6.1.4 (e) and (f) inheritance), the certificate's signature
algorithm identifier, the exact `tbsCertificate` octets from the input and the `signatureValue` octets.
`id-alg-unsigned` (RFC 9925 4) never reaches the verifier: the path fails first with `Reason::UnsignedAlgorithm`. The
outer and inner signature algorithm identifiers are compared byte for byte by x509kit at read time (RFC 5280 4.1.1.2), and a
difference is an unreadable certificate.

The tlskit adapter is `extras/certpath-tlskit` (D4, `PLAN.md`): `TlskitVerifier` maps `sha256/384/512WithRSAEncryption`,
`ecdsa-with-SHA256` and `ecdsa-with-SHA384` (and SHA-1 RSA under `allow_legacy`) to the TLS schemes and verifies under
`ProtocolVersion::Tls12` rules. Results recorded on 2026-12-04 (`extras/certpath-tlskit/tests/real.rs`): the OpenSSL-built
P-256 and RSA-2048 chains verify and a flipped octet does not; of the 40 real CA certificates of x509kit's fixtures,
openssl verifies 26 as self-signed: 17 verify under the adapter, 8 are `Unsupported` (SHA-1, MD2, MD5, ECDSA with
SHA-512) and 1 (SHA-256 ECDSA under a P-384 key) is one that `sigverify` refuses as a hash weaker than the curve, which verifies
with `allow_legacy`; none is rejected that openssl accepts. The other 14 are intermediates whose issuer is not in the set.
