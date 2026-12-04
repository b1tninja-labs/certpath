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

## Decision

The core defines its own `Verifier` trait (M4: accepted, rejected, unsupported, plus the data a path step has) and
carries no cryptography. The tlskit adapter is a row (M10) because it forces a path dependency on all of `tlskit` and
widening `sigverify` or the adapter's placement is the owner's call (D4). Rejection-of-unsigned (RFC 9925 4) belongs
before the verifier is called: id-alg-unsigned is not forwarded.

`no_std` holds: `tlskit` is `no_std` plus alloc, as is `certpath`.
