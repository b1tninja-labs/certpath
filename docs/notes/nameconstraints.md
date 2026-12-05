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
- SmtpUTF8Mailbox: RFC 9598 3, 5 and 6 are read (2026-12-04). A name of that `otherName` type (`id-on` 9, `1.3.6.1.5.5.7.8.9`) is tested against the **rfc822Name** constraints by its domain part, the local part stripped (RFC 9598 6 paragraph 3): host form, domain form, excluded wins. The domain must be LDH with A-labels (a U-label is malformed); case is folded by the host comparison. A value that is not a UTF8String mailbox is malformed once an email constraint applies. A *constraint* on the otherName itself is still an unsupported form, and refuses every otherName name, an SmtpUTF8Mailbox included. The crate does not check that the local part is non-ASCII (RFC 9598 3 paragraph 5 is the CA's).
- A domain name text, in a name or in a constraint, has labels of at most 63 octets and a total of at most 253 (RFC 1035 2.3.4, 3.1); a longer one is malformed, as an empty label is.
- IP address families that differ never match.
- The cost is names times subtrees, and the product of two sets when a constraint is folded in: a counted budget (`DEFAULT_WORK_LIMIT`, `Inputs::name_work_limit`) is spent by every test and fold across the whole path and refuses the path with `NameConstraintLimit` when it runs out. A permitted pass charges one unit for the name and one for each subtree (the worst case, not the position of the match), an excluded pass likewise, a directory name additionally its RDN count for each subtree, a fold twice the product. `tests/costbound.rs` pins the accounting; `robustness::name_constraint_work_is_bounded` runs thousands of names against 512 subtrees.
- Name constraints on the trust anchor are not applied unless the caller opts in (`AnchorConstraints::Enforce`, `anchor-constraints.md`).

## Built (2026-12-04, `src/name_constraints.rs`)

Re-read through `primarysource` for this build, with the line ranges `rfc_read` printed (the same ranges are in
`docs/sources.md`): RFC 5280 4.2.1.10 (2243-2407), 4.2.1.6 (1987-2148), 6.1.1 (h), (i) (4322-4362), 6.1.2 (b), (c)
(4415-4435), 6.1.3 (b), (c) (4519-4774), 6.1.4 (g) (4845-4885), 7.4 (5568-5649), 7.5 (5650-5680); RFC 9549 2.2
(168-203) and 2.3 (204-243); RFC 3986 3 to 3.2.2 (876-1219). RFC 9598 was **not** read: the SmtpUTF8Mailbox row stays open and
an `otherName` constraint is an unsupported form.

The task text names "6.1.4 (g) and (h)". In RFC 5280 only (g) (1) and (2) are name constraint steps; (h) decrements
`explicit_policy` and `policy_mapping` for a certificate that is not self-issued and belongs to the policy rows.

### The state and the two set rules

`NameConstraintState` holds, for each of dNSName, rfc822Name, URI, iPAddress and directoryName, a permitted set that is
absent (unrestricted) or present (possibly empty: 6.1.1 (h), every name of the type is then invalid) and an excluded set.
Step (g) (1) intersects, (g) (2) takes the union, and a type the extension does not list is left alone. Every subtree of a
supported type is *nested or disjoint* with every other of its type (a label suffix, an RDN prefix, an address prefix), so
the intersection of two unions is the set of subtrees of either side that lie inside a subtree of the other, and the union
is the concatenation. The examples of 6.1.4 (g) are tests: `example.com` meets `foo.example.com` in `foo.example.com`, meets
`example.net` in the empty set. A counted bound (`MAX_SUBTREES`, 512 per type) keeps the product work finite; the
robustness row `robustness::name_constraint_work_is_bounded` (names times subtrees across a path) is a separate open row.

### Matching

- **dNSName** (4.2.1.10 paragraph 8, RFC 9549 2.3): label by label, ASCII case-insensitive, any number of labels added on
  the left. The empty constraint holds every name (zero labels added to nothing). A constraint with a leading period has no
  definition for DNS names: unsupported. A name with an empty label (a trailing period too) or a byte outside letters,
  digits, hyphen and underscore (`*` is allowed in a name) is malformed, and so is one with a label that starts with `xn--`
  and is not a valid A-label (IDNA2008: it decodes, its U-label is valid and encodes back to the label; `idna.md`, 2026-12-05):
  it is never normalised, because normalising
  `bad.example.` to `bad.example` is how an exclusion is bypassed, and ignoring it is how a permit is bypassed.
- **rfc822Name** (paragraph 7, RFC 9549 2.2 and 7.5 as replaced): the constraint is a host (`example.com`) or a domain with a
  leading period (`.example.com`, subdomains only). The host of a mailbox is what follows the **last** `@` (a quoted local
  part may carry one). The particular-mailbox form (a constraint containing `@`) was removed by RFC 9549 2.2: unsupported,
  as is an empty constraint. A name with no local part, no host, or a host with an empty label is malformed.
- **uniformResourceIdentifier** (paragraph 6, RFC 3986): scheme, then `//`, authority up to the first `/`, `?` or `#`, at
  most one `@` (userinfo), the host before an optional all-digit port. A bracketed IP literal, a host whose last label is
  digits only (so `192.0.2.1` and `1.2.3`), an empty label, anything outside letters, digits, hyphen and underscore, a missing
  authority and a relative reference are **not constrainable and rejected** when a URI constraint applies, as the RFC says. A
  host with percent-encodings is normalized first (2026-12-05, RFC 5280 7.4 paragraphs 5 to 9, `names::uri::normalize_host`): an
  encoded unreserved octet is decoded (`host%2Eexample.com` is `host.example.com`) and percent-encoded UTF-8 is converted to
  A-labels by IDNA2008 (`r%C3%A9sum%C3%A9.example` is `xn--rsum-bpad.example`); an encoded reserved octet, bytes that are not UTF-8
  and an invalid IDN are not constrainable. `name_constraints::uri_host` keeps the old strict reading (no `%`);
  `uri_host_normalised` and `uri_within` are the checked ones. The same host and domain forms as rfc822Name.
- **iPAddress** (paragraph 12): a constraint is address then mask, 8 or 32 octets (x509kit enforces the lengths); the mask
  must be a run of ones then zeros (the RFC is silent: malformed otherwise, a project choice); a name is within when its
  first prefix-length bits equal the base's (bits of the base outside the mask are ignored). Families never match.
- **directoryName** (paragraphs 10, 11): the subject DN when non-empty, and every directoryName in the SAN, by
  `names::dn_within` (the 7.1 comparison, ASCII subset). A pair the comparison cannot decide (non-ASCII text in values that
  differ) is `NameConstraintUnsupported`, never a pass.
- **Legacy emailAddress** (paragraph 9): applied when email constraints are in force and the certificate has **no
  subjectAltName extension**, as written. OpenSSL applies it whatever the SAN holds; certpath does not (a deliberate
  difference, `docs/notes/oracles.md`). The attribute must be a mailbox (else malformed).

### Forms and values that are not processed (all refused, never skipped)

- `minimum` other than 0 and any `maximum` (paragraph 5), and a constraint on `otherName`, `x400Address`, `ediPartyName` or
  `registeredID` (paragraphs 4, 14): the form is flagged in the state and a **later name of that form** is refused
  (`NameConstraintBaseDistance`, `NameConstraintUnsupported`). The RFC requires this only for a critical extension;
  certpath does it whatever the criticality (the stricter reading; a non-critical name constraints extension is itself a
  CA violation, paragraph 3). Once an `otherName` constraint is in force every `otherName` in a later certificate is
  refused, whatever its type-id, since the semantics of the constraint are not defined here.
- A constraint of a *supported* type with a syntax outside the rules above is refused when the extension is processed
  (6.1.4 (g)), not when a name of that type appears.
- The initial permitted and excluded inputs (6.1.1 (h), (i)) are `Inputs::names` (`NameInputs`: the two base lists and the
  types whose permitted set is empty), turned into the state by `PathState::initialise` through `with_initial` and
  `permit_nothing`; a base the matching rules do not define is `Step::Inputs` at position 0. `inputs::initial_subtree_inputs`.

### Evidence

`tests/nameconstraints.rs` (one test per row, built DER certificates), `tests/names.rs` (the four matcher rows), the
OpenSSL chains `tests/data/chains/nc-*.der` with `oracle-nc.txt` (`docs/notes/oracles.md`), and PKITS 4.13 (38 cases,
`tests/data/pkits_nc_cases.tsv`, run when `CERTPATH_PKITS_DIR` is set; all 38 agree with an accept-all verifier).
Mutants are recorded in `docs/notes/robustness.md`.
