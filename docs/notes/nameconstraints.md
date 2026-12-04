# Name constraints

Read: RFC 5280 4.2.1.10 in full, 6.1.1 (h), (i), 6.1.2 (b), (c), 6.1.3 (b), (c), 6.1.4 (g); RFC 9549 2.2.

- Applies to the subject DN and subject alternative names; restrictions apply only when a name of the type is present.
  Not applied to a self-issued certificate unless it is the last in the path. Excluded wins over permitted.
- Processing set operations: intersect for permitted, union for excluded, a name type not mentioned unchanged. The
  empty permitted set for a type rejects any name of that type (6.1.1 (h)).
- Required forms: directoryName MUST be processable; dNSName, rfc822Name, URI and iPAddress SHOULD. A critical constraint on
  a form that appears in a later certificate must be processed or the certificate rejected. x400Address, ediPartyName,
  registeredID: CAs SHOULD NOT constrain; otherName semantics are not defined by 5280.
- minimum MUST be zero and maximum absent; if a critical extension has other values for a form that appears,
  process or reject: certpath rejects.
- URI: the constraint applies to the host; a leading period matches subdomains, not the bare domain; a SAN URI
  without an FQDN host is rejected when a URI constraint applies.
- Email: host constraint matches all mailboxes at the host; leading period matches mailboxes in subdomains. RFC 9549
  removes the particular-mailbox form. The legacy emailAddress attribute in the subject is constrained when there is no
  SAN.
- IP: constraint is address plus mask, 8 octets for IPv4 and 32 for IPv6.
- directoryName: the section 7.1 comparison "at a minimum"; constraints should be stated identically to the encoding
  used. A subtree is a prefix of RDNs.

## Choices and gaps

- Non-contiguous masks: the RFC does not say. certpath rejects them as malformed (row, project choice).
- SmtpUTF8Mailbox constraints wait for RFC 9598 section 3 to be read.
- IP address families that differ never match.
- The `permitted`/`excluded` cost is quadratic in names times subtrees; `robustness` bounds it.
- Name constraints on the trust anchor are not applied unless mapped by the caller (RFC 6818 section 4 text).
