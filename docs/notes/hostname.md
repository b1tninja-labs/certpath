# Hostname verification (RFC 9525 section 6)

Built 2026-12-04 as `src/hostname.rs` (exported as `certpath::hostname`), tests in `tests/hostname.rs` and a unit test
beside the SRVName reader. Independent of path validation (`ROADMAP.md` D8): the caller composes `validate` and
`hostname::verify`.

## What was read

RFC 9525 (PROPOSED STANDARD, current, 2023-11; obsoletes RFC 6125; `rfc_info` and `rfc_errata` checked: one erratum, editorial,
held) sections 2, 4, 6 (all of 6.1 to 6.6) and 7 (7.1 to 7.7); RFC 5280 4.2.1.6 (lines 1987-2148); RFC 4985 section 2 and
the `id-on` arc; the RFC 3986 productions for scheme, authority, userinfo, host, reg-name and port (ABNF lines only).
Line ranges are in `docs/sources.md`. Not read: RFC 9525 sections 1, 3, 5, 8 to 10 and Appendix A; RFC 6125.

## The rules, and where each is

- The reference identifier list is built by the client independently of the presented identifiers (6.1.1 paragraph 1):
  `hostname::verify` takes `&[Reference]`, nothing derives a reference from the certificate. Order is the caller's priority
  and the first reference with a match is reported (6.2 paragraph 1: stop at the first success).
- DNS-ID, IP-ID, SRV-ID and URI-ID are `Reference::{Dns, Ip, Srv, Uri}` (2 paragraph 6, 6.1.1 paragraph 8). The Common Name and
  every other subject RDN are never read (2 paragraphs 9 and 10): `verify` looks at the `subjectAltName` and nothing else, so a
  certificate without one is `Error::NoSubjectAltName`.
- DNS match (6.3 paragraphs 2 and 3): label by label, case-insensitive ASCII, A-labels only (2 paragraph 2: "any characters
  outside the range described in US-ASCII are prohibited"). A reference containing a U-label is `Error::InvalidReference`
  (`Reference::Dns` converts nothing); `Reference::DnsU` takes a name that may hold U-labels and converts it to A-labels by
  IDNA2008 first (`names::idna::domain_to_ascii`, no mapping, the strict validity test; `idna.md`), as 6.3 paragraph 3 asks, and
  a name that does not convert is `InvalidReference` too. **Every `xn--` label**, in a reference or in a presented identifier,
  must be a valid A-label (it decodes, the U-label is valid IDNA2008, and it encodes back to the same label); a fake one is an
  invalid reference, or an invalid presented identifier that is ignored. The former deviation D9 is closed for `DnsU`
  (`ROADMAP.md` D9).
- Wildcards (6.3 paragraphs 4 to 7): only a presented identifier, only when `Options::wildcards` is set (the paragraph applies
  "if the technology specification supports wildcards"; there is no default), one `*`, exactly the whole left-most label, matches
  exactly one label of the reference. A presented identifier that does not meet this is invalid and ignored (paragraph 6), which
  here means it matches nothing and does not stop the rest of the certificate from matching.
- IP-ID (6.2 paragraph 3, 6.4 paragraph 1): the reference is 4 or 16 octets and equals an `iPAddress` entry octet for octet
  (`name_constraints::ip_addresses_equal`, the same function the name constraint code uses). An IPv4-mapped IPv6 address is
  not the IPv4 address. Text to octets is the caller's job (2 paragraph 3).
- SRV-ID (6.2 paragraph 3, 6.5): reference `_Service.Name` against an `otherName` of type `id-on-dnsSRV`
  (1.3.6.1.5.5.7.8.7, from RFC 4985 section 2 and its Appendix A.1) holding one `IA5String`; the service matches case-insensitively
  (6.5 paragraph 3), the underscore is part of it, and it combines only with its own domain (6.5 paragraph 2).
- URI-ID (6.2 paragraph 3, 6.5 paragraph 4, 7.2 paragraph 1): scheme (case-insensitive) and the `reg-name` host; any other part is
  ignored. A host with percent-encodings is normalized as RFC 5280 7.4 asks (unreserved octets decoded, percent-encoded UTF-8
  converted to A-labels by IDNA2008: `names::uri::normalize_host`); `Reference::UriU` is an IRI mapped to a URI first
  (RFC 3987 3.1). A presented URI with no scheme or no host that is a name is "not a valid URI-ID and MUST be ignored".
- Outcome (6.6 paragraph 1): `Ok(Matched { index, reference })`, the matched reference identifier. No match is `Error::Mismatch`;
  no option accepts a mismatch (6.6 paragraph 3: the check must not be disabled by default; there is no switch at all).
- A DNS-ID reference never matches an SRV or URI entry, and the reverse (6.1.2 paragraph 4: a DNS-ID presented "lacks the
  appropriate application service type portion").

## Choices where the text leaves room (this crate's, not quoted rules; all of them refuse)

- The bare wildcard `*` as a presented identifier is invalid here (the text only requires "the complete content of the
  left-most label"). `*.com` is not refused: protection against a wildcard in a public suffix "is beyond the scope" (7.1 paragraph 5).
- A reference identifier must be in preferred name syntax: letters, digits and hyphens in labels of 1 to 63 octets, no label
  starting or ending with a hyphen, at most 253 octets, no trailing period, and a last label that is not all digits (an IPv4
  address in text is an IP-ID, not a DNS-ID: 7.4 paragraph 2). Underscores are refused (preferred name syntax; the SRV
  service label is the one place an underscore is allowed). The same syntax decides which presented names are valid.
- An invalid reference refuses the whole call (`InvalidReference(index)`), it is never skipped, so a list cannot hide a bad
  entry behind a good one.
- A URI whose host is a bracketed literal or ends in a digits-only label is not a `reg-name` here (7.2, 7.4 paragraph 2): refused
  as a reference, ignored as presented. A URI with a second `@`, a non-numeric port or any non-ASCII octet is refused or ignored.
- A reference or presented identifier with an octet at or above 0x80, a NUL or any other byte outside the syntax never matches,
  so the NUL truncation attack on `dNSName` has nothing to work with.
- An unreadable `subjectAltName` (`CertView::decoded` failing) is `Error::UnreadableSubjectAltName`, not "absent".

## Known differences from OpenSSL

See `docs/notes/oracles.md`: OpenSSL accepts partial-label wildcards (`f*.example.net`) and falls back to the subject CN when
there is no `subjectAltName`; certpath does neither. Everything else of the 19 cases run agrees.

## Not done

Public-suffix checks, SRV-ID built from an IP address (6.4 paragraph 3: the
RFC does not specify it), URI-IDs with an IP host (6.4 paragraph 2: "a URI that contains an IP address might be matched against an
IP-ID in place of a URI-ID by some lenient clients"; the caller builds an IP-ID instead), the text forms of IP addresses, and
matching the `XmppAddr` and other application-specific identifiers (4.1 paragraph 2, item 6: out of scope of RFC 9525).
