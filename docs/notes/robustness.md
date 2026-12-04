# Robustness plan

Model: `tlskit`'s `tests/robustness.rs` and `noleak.rs` (read-only). Nothing is built; these are the rows' intentions.

- **Mutation sweep.** Every single-octet corruption and every truncation of a fixed set of valid paths (RFC 5280
  appendix C, a constructed path with name constraints and policies) returns a typed error or the same success; never a
  panic, never an acceptance of what was rejected before, in bounded time.
- **Bounds.** Maximum path length, maximum extensions per certificate, maximum SAN and subtree counts, maximum policy
  graph nodes (a counted budget, polynomial in the input). RFC 9618 motivates the last: the tree algorithm took
  exponential space.
- **Hostile names.** Deep or very long DNs, over-long labels, embedded NULs in IA5String values (a classic hostname bug),
  non-ASCII octets in dNSName, IPv4 and IPv6 forms with the wrong length.
- **No leaks.** Error payloads are fixed (`results.md`); a test formats every error with `Debug` and `Display` and checks
  none contains a byte of the input certificate.
- **Alloc failure** is out of scope (the `alloc` crate aborts); the bounds make allocation sizes predictable.
