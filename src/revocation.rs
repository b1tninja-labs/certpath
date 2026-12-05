//! Revocation status as data the caller gives. RFC 5280 6.1.3 (a) (3). No CRL or OCSP response is parsed here.

use crate::reader::CertView;

/// The caller's answer for one certificate at the validation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// Known not to be revoked at the time.
    NotRevoked,
    /// Revoked at or before the time.
    Revoked,
    /// The caller could not find out. A distinct failure; the caller's policy decides whether to map it.
    Unknown,
}

/// The caller's revocation lookup.
pub trait RevocationStatus {
    /// The status of the certificate at path position `index` (0 is the one issued by the anchor) at `time`.
    fn status(&self, index: usize, certificate: &CertView<'_>, time: i64) -> Status;
}

/// A lookup that vouches for everything. Use it only when revocation is checked by other means, and say so.
#[derive(Clone, Copy, Debug, Default)]
pub struct AssumeNotRevoked;

impl RevocationStatus for AssumeNotRevoked {
    fn status(&self, _index: usize, _certificate: &CertView<'_>, _time: i64) -> Status {
        Status::NotRevoked
    }
}
