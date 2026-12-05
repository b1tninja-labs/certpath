//! A first-party Rust RFC 5280 section 6 certification path validator: no I/O, no third-party dependency, built on
//! x509kit; the trust decision inputs (anchors, time, policy) are the caller's.
//!
//! Status: milestones M1 to M7. [`validate`] runs the basic path checks of RFC 5280 6.1.3 (a) and 6.1.4
//! (k), (l), (m), (n), (o), 6.1.5 (f) over a path the caller supplies: signature (through the caller's
//! [`SignatureVerifier`]), validity at the caller's time, revocation status (the caller's [`RevocationStatus`], or [`CrlChecker`], which applies RFC 5280 6.3 to CRLs the caller supplies),
//! issuer chaining by the RFC 5280 7.1 name match, basic constraints, path length, key usage and critical
//! extensions. Name constraints (RFC 5280 4.2.1.10, 6.1.3 (b), (c), 6.1.4 (g)) are processed by
//! [`name_constraints`]. Policy processing (6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j), 6.1.5 (a), (b), (g)) is
//! built as RFC 9618 amends it, see [`policy`]: the result carries the authority-constrained and user-constrained
//! policy sets. An anchor may also be an RFC 5914 `TrustAnchorInfo` ([`trust_anchor_info`]), whose controls are always enforced, and the opt-in strict profile ([`profile`]) refuses or warns by x509kit's profile lint. Hostname verification (RFC 9525 section 6 against a leaf's `subjectAltName`) is [`hostname`], independent
//! of path validation. `ROADMAP.md` is the authority on what is built.
//!

#![no_std]

extern crate alloc;

pub mod anchor;
pub mod basic;
pub mod chain;
pub mod critical;
pub mod crl;
pub mod crl_select;
pub mod hostname;
pub mod inputs;
pub mod name_constraints;
pub mod names;
pub mod ocsp;
pub mod policy;
pub mod profile;
pub mod reader;
pub mod result;
pub mod revocation;
pub mod sig;
pub mod trust_anchor_info;
pub mod usage;
pub mod validity;

pub use anchor::TrustAnchor;
pub use crl::{Assessment, Cause, CrlChecker, CrlInput, CrlSet};
pub use inputs::{AnchorConstraints, Inputs, NameInputs, PathState, Purpose};
pub use names::{NameOptions, TeletexMapping};
pub use reader::{CertView, LookupError};
pub use result::{Error, Output, Reason, Step, validate};
pub use revocation::{
    AssumeNotRevoked, MissingInfo, OcspRecord, OcspStatus, RevocationStatus, Status,
};
pub use sig::{SignatureRequest, SignatureVerifier, Verdict, WorkingKey};

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "certpath");
    }
}
