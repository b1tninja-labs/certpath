//! Issuer chaining. RFC 5280 6.1.3 (a) (4), 6.1.4 (c), 6.1.2 (j).

use crate::names::{self, NameError};
use x509kit::Name;

/// The certificate issuer name is the `working_issuer_name`, by the RFC 5280 7.1 match.
///
/// # Errors
/// [`NameError`] when the comparison is outside the supported subset (see [`crate::names`]).
pub fn issuer_is_working_name(issuer: Name<'_>, working: Name<'_>) -> Result<bool, NameError> {
    names::dn_matches(issuer, working)
}
