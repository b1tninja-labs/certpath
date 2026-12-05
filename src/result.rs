//! Typed errors, the output, and the entry point that wires RFC 5280 6.1 in the order of its figure 2.
//!
//! An [`Error`] names the section 6 step, the path position and a fixed reason; it carries no input. Position 0 is
//! the certificate issued by the trust anchor. The first failing certificate and, within it, the first failing step
//! in the order of 6.1.3 (a) (1) to (4), then 6.1.4 (k), (l), (m), (n), (o) or 6.1.5 (f), is the one reported.

use core::fmt;

use crate::anchor::TrustAnchor;
use crate::basic;
use crate::chain;
use crate::critical::{self, Position};
use crate::inputs::Inputs;
use crate::name_constraints::NameConstraintState;
use crate::names::{self, NameError};
use crate::reader::CertView;
use crate::revocation::{self, RevocationStatus, Status};
use crate::sig::{self, SignatureRequest, SignatureVerifier, Verdict, WorkingKey};
use crate::usage;
use crate::validity::{self, Outside};
use x509kit::oids;

/// The step of RFC 5280 section 6 that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// 6.1.1: the inputs (path length, duplicates, unsupported inputs).
    Inputs,
    /// Reading the certificate (RFC 5280 4.1) before any step applies.
    Reading,
    /// 6.1.3 (a) (1): the signature.
    Signature,
    /// 6.1.3 (a) (2): the validity period.
    Validity,
    /// 6.1.3 (a) (3): revocation status.
    Revocation,
    /// 6.1.3 (a) (4): the issuer name.
    IssuerName,
    /// 6.1.3 (b) and (c), and 6.1.4 (g): name constraints.
    NameConstraints,
    /// 6.1.4 (k): basic constraints.
    BasicConstraints,
    /// 6.1.4 (l) and (m): the path length.
    PathLength,
    /// 6.1.4 (n): key usage.
    KeyUsage,
    /// 6.1.4 (o) and 6.1.5 (f): extensions.
    Extensions,
    /// The opt-in purpose check on the target.
    Purpose,
}

/// A fixed reason. No variant carries input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// The path is empty.
    EmptyPath,
    /// The path is longer than [`Inputs::max_path_len`].
    PathTooLong,
    /// The same certificate appears twice in the path.
    DuplicateCertificate,
    /// `initial-explicit-policy` was requested; policy processing is not built.
    PolicyProcessingNotBuilt,
    /// x509kit refused the certificate.
    Unreadable,
    /// The signature value is not a whole number of octets.
    MalformedSignature,
    /// The certificate is signed with `id-alg-unsigned` (RFC 9925 4), which is never a valid signature.
    UnsignedAlgorithm,
    /// The verifier rejected the signature.
    SignatureRejected,
    /// The verifier does not support the algorithm or key.
    SignatureUnsupported,
    /// The time is before `notBefore`.
    NotYetValid,
    /// The time is after `notAfter`.
    Expired,
    /// The caller's lookup says the certificate is revoked.
    Revoked,
    /// The caller's lookup could not tell.
    RevocationUnknown,
    /// The issuer is not the working issuer name.
    IssuerMismatch,
    /// A name comparison needs preparation tables this crate does not have, or a value is malformed.
    NameComparisonUnsupported,
    /// An intermediate is not a CA by its `basicConstraints` (or is version 1 or 2 and not vouched for).
    NotCa,
    /// `max_path_length` is exhausted.
    PathLengthExceeded,
    /// `keyUsage` is present without `keyCertSign` in an intermediate.
    KeyCertSignMissing,
    /// x509kit could not parse an extension, so its criticality is unknown.
    UnparsedExtension,
    /// A recognised extension does not decode.
    UndecodableExtension,
    /// A critical extension is not recognised.
    UnrecognisedCriticalExtension,
    /// An extension whose processing is not built (policy mappings, policy constraints, inhibit anyPolicy).
    UnsupportedExtension,
    /// A name is not within any permitted subtree of its type (6.1.3 (b)).
    NameNotPermitted,
    /// A name is within an excluded subtree (6.1.3 (c)).
    NameExcluded,
    /// A constraint, or a constrained name form, that this crate does not process: an `otherName`, `x400Address`,
    /// `ediPartyName` or `registeredID` constraint when such a name appears, a constraint whose syntax the matching
    /// rules do not define, or a name with text outside the supported subset.
    NameConstraintUnsupported,
    /// A critical or non-critical name constraint with a nonzero `minimum` or a `maximum` for a name form that
    /// appears (RFC 5280 4.2.1.10): not processed, so rejected.
    NameConstraintBaseDistance,
    /// A name or a constraint that cannot be interpreted: an empty label, a URI without a host name that is a fully
    /// qualified domain name, a mailbox without a host, an `iPAddress` mask that is not a prefix.
    NameMalformed,
    /// The name constraint state grew past [`crate::name_constraints::MAX_SUBTREES`] subtrees of one type.
    NameConstraintLimit,
    /// The target does not permit the caller's purpose.
    PurposeNotPermitted,
}

/// A failed validation: the step, the path position and the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// The step that failed.
    pub step: Step,
    /// The path position, 0 for the certificate issued by the anchor.
    pub index: usize,
    /// Why.
    pub reason: Reason,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "path validation failed at certificate {} in step {:?}: {:?}",
            self.index, self.step, self.reason
        )
    }
}

impl core::error::Error for Error {}

/// What a successful validation returns (RFC 5280 6.1.6, without the policy tree: policy processing is not
/// built, so no policy output exists and none is implied).
#[derive(Clone, Copy, Debug)]
pub struct Output<'a> {
    /// `working_public_key`, its algorithm and parameters after the target: the target's key.
    pub working_key: WorkingKey<'a>,
    /// The number of certificates in the path.
    pub path_len: usize,
}

const fn err(step: Step, index: usize, reason: Reason) -> Error {
    Error {
        step,
        index,
        reason,
    }
}

fn name_reason(_: NameError) -> Reason {
    Reason::NameComparisonUnsupported
}

/// Validate `path` (ordered from the certificate issued by the anchor to the target) against `anchor` at
/// `inputs.time`, following RFC 5280 6.1 in the order of its figure 2.
///
/// # Errors
/// The first [`Error`] in path and step order.
pub fn validate<'a>(
    path: &[&'a [u8]],
    anchor: &TrustAnchor<'a>,
    inputs: &Inputs<'_>,
    verifier: &dyn SignatureVerifier,
    revocation: &dyn RevocationStatus,
) -> Result<Output<'a>, Error> {
    let n = path.len();
    if n == 0 {
        return Err(err(Step::Inputs, 0, Reason::EmptyPath));
    }
    if n > inputs.max_path_len {
        return Err(err(Step::Inputs, 0, Reason::PathTooLong));
    }
    for (i, c) in path.iter().enumerate() {
        if path[..i].contains(c) {
            return Err(err(Step::Inputs, i, Reason::DuplicateCertificate));
        }
    }
    if inputs.initial_explicit_policy {
        return Err(err(Step::Inputs, 0, Reason::PolicyProcessingNotBuilt));
    }
    // 6.1.2: working key from the anchor, working issuer name from the anchor, max_path_length is n.
    let mut key = WorkingKey::from_spki(anchor.key);
    let mut issuer_name = anchor.name;
    let mut max_path_length = n;
    // 6.1.2 (b), (c): no restriction until a certificate imposes one.
    let mut subtrees = NameConstraintState::new();
    for (i, der) in path.iter().enumerate() {
        let last = i + 1 == n;
        let cert = CertView::read(der, &inputs.read_policy)
            .map_err(|_| err(Step::Reading, i, Reason::Unreadable))?;
        // 6.1.3 (a) (1)
        signature_step(&cert, &key, verifier).map_err(|r| err(Step::Signature, i, r))?;
        // 6.1.3 (a) (2)
        validity::check(&cert.validity(), inputs.time).map_err(|o| {
            err(
                Step::Validity,
                i,
                match o {
                    Outside::NotYetValid => Reason::NotYetValid,
                    Outside::Expired => Reason::Expired,
                },
            )
        })?;
        // 6.1.3 (a) (3), skipped by RFC 9608 4 for a certificate with noRevAvail or ocsp-nocheck.
        if !revocation::skips_status_check(&cert) {
            match revocation.status(i, &cert, inputs.time) {
                Status::NotRevoked => {}
                Status::Revoked => return Err(err(Step::Revocation, i, Reason::Revoked)),
                _ => return Err(err(Step::Revocation, i, Reason::RevocationUnknown)),
            }
        }
        // 6.1.3 (a) (4)
        if !chain::issuer_is_working_name(cert.issuer(), issuer_name)
            .map_err(|e| err(Step::IssuerName, i, name_reason(e)))?
        {
            return Err(err(Step::IssuerName, i, Reason::IssuerMismatch));
        }
        // 6.1.3 (b), (c): skipped for a self-issued certificate unless it is the last in the path.
        let self_issued = if last {
            false
        } else {
            names::self_issued(cert.subject(), cert.issuer())
                .map_err(|e| err(Step::PathLength, i, name_reason(e)))?
        };
        if !self_issued {
            subtrees
                .check(&cert)
                .map_err(|r| err(Step::NameConstraints, i, r))?;
        }
        // 6.1.3 (d) to (f): policy processing is not built; its extensions are refused by the extension step below.
        if last {
            // 6.1.5 (c) to (e), (f).
            key = key.handoff(cert.spki());
            critical::check(&cert, Position::Target).map_err(|r| err(Step::Extensions, i, r))?;
            usage::check_purpose(&cert, &inputs.purpose).map_err(|r| err(Step::Purpose, i, r))?;
        } else {
            // 6.1.4 (c) to (f).
            issuer_name = cert.subject();
            key = key.handoff(cert.spki());
            // 6.1.4 (g): applies to a self-issued certificate too.
            subtrees
                .apply(&cert)
                .map_err(|r| err(Step::NameConstraints, i, r))?;
            // 6.1.4 (k), (l), (m), (n), (o).
            let constraint =
                basic::intermediate_must_assert_ca(&cert, inputs.accept_v1_v2_intermediates)
                    .map_err(|r| err(Step::BasicConstraints, i, r))?;
            basic::path_length_step(&mut max_path_length, self_issued, constraint)
                .map_err(|r| err(Step::PathLength, i, r))?;
            basic::key_cert_sign_when_key_usage_present(&cert)
                .map_err(|r| err(Step::KeyUsage, i, r))?;
            critical::check(&cert, Position::Intermediate)
                .map_err(|r| err(Step::Extensions, i, r))?;
        }
    }
    Ok(Output {
        working_key: key,
        path_len: n,
    })
}

fn signature_step(
    cert: &CertView<'_>,
    key: &WorkingKey<'_>,
    verifier: &dyn SignatureVerifier,
) -> Result<(), Reason> {
    let algorithm = cert.signature_algorithm();
    if oids::is(&algorithm.oid, sig::ID_ALG_UNSIGNED) {
        return Err(Reason::UnsignedAlgorithm);
    }
    let signature = cert.signature().ok_or(Reason::MalformedSignature)?;
    let request = SignatureRequest {
        key,
        signature_algorithm: algorithm,
        signed: cert.tbs_der(),
        signature,
    };
    match verifier.verify(&request) {
        Verdict::Accepted => Ok(()),
        Verdict::Rejected => Err(Reason::SignatureRejected),
        _ => Err(Reason::SignatureUnsupported),
    }
}
