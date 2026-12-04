# Results and errors

Source: RFC 5280 6.1.3 paragraph 27 and 6.1.4 paragraph 33 (a failure indication and "an appropriate reason"), RFC 9618 5.6
(the success outputs), `tlskit`'s error design (read-only; `AGENTS.md` invariant 5: payloads are `&'static str`).

- One `Error` enum. Each variant names the section 6 step (for example `6.1.3 (a)(4)`) and carries the path index `i` as a
  number. No variant holds a name, an OID, an extension value or a serial number: these can be the caller's
  untrusted input and a log of a rejected certificate is the caller's decision, not the library's.
- The "secret and PII leaks not applicable" point from the brief: there are no secrets here (all inputs are
  public certificates), but names and subjects are personal data in some certificates, so the no-payload rule stands.
- Distinct failures that a caller policy may treat differently: signature rejected, signature algorithm unsupported,
  revocation unknown, name form unconstrainable, extension undecodable.
- Success returns `user_constrained_policy_set` (with qualifiers only when asked), the target's working public key,
  algorithm and parameters (RFC 9618 5.6). A failure returns nothing else.
- `core::error::Error` is implemented (stable since 1.81, below MSRV 1.85).
- Hostname errors are separate from path errors: a valid path with a mismatched name is a different decision.
