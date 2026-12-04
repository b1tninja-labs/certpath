# Extensions

Read (RFC 5280, `rfc_read`, 2026-12-04): 4.2 (introduction and the critical rule), 4.2.1.5 policy mappings, 4.2.1.6 subject
alternative name, 4.2.1.9 basic constraints, 4.2.1.10 name constraints, 4.2.1.11 policy constraints, 4.2.1.12 extended
key usage, 4.2.1.14 inhibit anyPolicy, and 4.2.1.3 key usage to paragraph 11 (the tool paged there). **Not read:**
4.2.1.4 certificate policies, which the policy rows need; the row says so.

## What x509read gives and does not give

`x509read` (`D:/code/berkit/crates/x509read`, in progress, uncommitted, read-only here) returns, per extension, the OID,
the critical flag (absent means FALSE, matching 4.1 as its doc cites) and the contents of `extnValue` undecoded, or
`Extension::Unparsed` with the encoding when the extension itself is not one DER value. It rejects duplicate
extension OIDs in the certificate (the 4.2 rule that a certificate MUST NOT include more than one instance). It
decodes no extension value. So the M1 decoders are certpath's (D2). The reading is over `berkit` TLV and DER rules.

## Facts used

- 4.2: a critical extension that is not recognised, or whose information cannot be processed, means the
  certificate is rejected; a recognised non-critical extension MUST be processed; a non-critical unrecognised one MAY be
  ignored. Applications MUST recognise key usage, certificate policies, SAN, basic constraints, name constraints,
  policy constraints, extended key usage and inhibit anyPolicy; SHOULD recognise the key identifiers and policy
  mappings.
- OIDs from the text: id-ce is 2.5.29; keyUsage 15, subjectAltName 17, basicConstraints 19, policyMappings 33,
  nameConstraints 30, policyConstraints 36, extKeyUsage 37, inhibitAnyPolicy 54; anyPolicy is 2.5.29.32.0
  (4.2.1.14 paragraph 1); anyExtendedKeyUsage is id-ce-extKeyUsage.0. certificatePolicies is {id-ce 32} by implication
  of the anyPolicy OID but its section was not read.
- ASN.1 types read: BasicConstraints, NameConstraints with GeneralSubtree and BaseDistance, PolicyConstraints with
  SkipCerts, InhibitAnyPolicy, PolicyMappings, ExtKeyUsageSyntax, GeneralName's nine choices (4.2.1.6), iPAddress
  4 or 16 octets in a SAN and 8 or 32 in a constraint.

## Extended key usage is not section 6

4.2.1.12 says an EKU "in general" appears only in end entity certificates, and that both key usage and EKU apply
independently. Section 6 has no EKU step, and 6.2 lets an implementation add checks. `pkix` records its own EKU as an
opt-in verifier policy for the same reason. Errata 5802 and 6414 (verified, technical) change the bit lists that
accompany serverAuth and clientAuth; they are about which key usage bits are consistent, so the usage row says to
read them. No EKU chain rule is built (M5).

## Policy

Extension-level decisions that depend on the policy sections are in `policy.md`.
