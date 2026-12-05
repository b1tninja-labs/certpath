//! The network half of `certpath`'s revocation checking.
//!
//! The `certpath` core does no I/O (`AGENTS.md` invariant 7): it checks the CRLs and OCSP answers a caller hands it.
//! This package gets them. It is separate, with its own `[workspace]`, so the core never resolves it; it has no
//! third-party dependency (the owner rule of 2026-12-04, `ROADMAP.md` D1), and `std` is allowed here.
//!
//! * [`url`] and [`addr`]: `http` and `https` URLs through [`certpath::names::uri`], and the rule of which addresses a
//!   certificate may make this client connect to (the default refuses everything not globally reachable, because the
//!   URL is chosen by whoever issued a certificate that is not yet validated).
//! * [`http`]: a minimal HTTP/1.1 client over `TcpStream` with hard limits on the header size and count, the body, the
//!   redirects and every wait.
//! * [`crl`]: fetching a CRL, the content type and size checks, the freshness policy and an in-memory cache keyed by URI.
//! * [`ocsp`]: the request, its `GET` and `POST` forms, the responder URL from `authorityInfoAccess`, and the
//!   exchange.
//! * [`check`]: [`check::fetch_and_check`], the path validated with revocation status obtained from the network, hard
//!   failure by default.
//! * `https` (feature `https`): HTTPS through tlskit, with the caller's authenticator as the trust decision.
//!
//! What to fetch and which fetched CRL to use are decided by `certpath::crl_select`, which is in the core because it
//! needs no I/O. `docs/notes/fetch.md` in the repository records what was read and the choices made.

pub mod addr;
pub mod check;
pub mod crl;
pub mod http;
#[cfg(feature = "https")]
pub mod https;
pub mod ocsp;
pub mod url;
