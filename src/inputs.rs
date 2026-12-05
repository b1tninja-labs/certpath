//! The inputs of RFC 5280 6.1.1 that this crate processes. The path is a slice of DER certificates, ordered from the
//! one issued by the trust anchor to the target (RFC 5280 6.1.1 (a)); the time is the caller's (6.1.1 (b)).

use crate::policy::PolicyInputs;
use x509kit::Policy;

/// The upper bound on the path length n when the caller names none.
pub const DEFAULT_MAX_PATH_LEN: usize = 32;

/// An opt-in purpose check on the target certificate. Not part of RFC 5280 section 6; both extensions apply on
/// their own (RFC 5280 4.2.1.12 says an application checks both).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Purpose<'a> {
    /// A key usage bit that must be asserted when the target carries a `keyUsage` extension.
    pub key_usage: Option<x509kit::extvals::KeyUsageBit>,
    /// A key purpose (the arcs of a `KeyPurposeId`) that the target's `extKeyUsage` must name, when it has one.
    pub extended_key_usage: Option<&'a [u64]>,
    /// Accept `anyExtendedKeyUsage` as naming the purpose.
    pub allow_any_extended_key_usage: bool,
}

/// The caller's inputs besides the path and the anchor.
#[derive(Clone, Copy, Debug)]
pub struct Inputs<'a> {
    /// The validation time, seconds since 1970-01-01T00:00:00Z. No clock is read anywhere in the crate.
    pub time: i64,
    /// The largest path length accepted.
    pub max_path_len: usize,
    /// How strictly x509kit reads each certificate.
    pub read_policy: Policy,
    /// Accept version 1 and 2 certificates as intermediates (the caller vouches they are CAs by out-of-band
    /// means, RFC 5280 6.1.4 (k)). Default `false`.
    pub accept_v1_v2_intermediates: bool,
    /// The policy inputs of RFC 5280 6.1.1 (c), (e), (f), (g) and the limits on the policy graph.
    pub policy: PolicyInputs<'a>,
    /// The opt-in purpose check on the target.
    pub purpose: Purpose<'a>,
}

impl Inputs<'_> {
    /// Defaults at `time`: strict reading, no purpose check, no v1 or v2 intermediates.
    #[must_use]
    pub const fn new(time: i64) -> Self {
        Self {
            time,
            max_path_len: DEFAULT_MAX_PATH_LEN,
            read_policy: Policy::STRICT,
            accept_v1_v2_intermediates: false,
            policy: PolicyInputs::new(),
            purpose: Purpose {
                key_usage: None,
                extended_key_usage: None,
                allow_any_extended_key_usage: false,
            },
        }
    }
}
