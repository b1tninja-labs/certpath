//! The "certs-only" CMS message: the certificates of a degenerate `SignedData`, read and nothing else.
//!
//! RFC 5280 4.2.2.1 paragraph 13 says an `id-ad-caIssuers` HTTP or FTP URI points to a single DER certificate or to
//! "a collection of certificates in a BER or DER encoded 'certs-only' CMS message" (the message is RFC 2797's, whose
//! successor is RFC 10002 through RFC 5272; the syntax is RFC 5652). Paragraph 14: a client MUST accept the single
//! certificate and SHOULD accept the CMS message. This is that reader, kept as small as the job allows:
//!
//! * `ContentInfo { id-signedData, [0] EXPLICIT SignedData }` (RFC 5652 3, 5.1), read as BER (berkit: definite and
//!   indefinite lengths, every nested element validated);
//! * the degenerate case of RFC 5652 5.2 paragraph 8: no signers (`signerInfos` empty), `encapContentInfo` of type
//!   `id-data` with the content omitted. A message that carries signers or content is **not** "certs-only" and is
//!   refused rather than half-read;
//! * `certificates [0] IMPLICIT CertificateSet` (RFC 5652 10.2.3): the members that are X.509 `Certificate`
//!   (a `SEQUENCE`, RFC 5652 10.2.2) are returned as the encodings they have in the message; the other
//!   alternatives (`extendedCertificate` `[0]`, attribute certificates `[1]` and `[2]`, `other` `[3]`) are skipped and
//!   counted. `crls` are ignored.
//!
//! **No signature is looked at**: the message is unsigned by definition, and what it carries is untrusted data that
//! only ever enters the pool of a path search (`certpath::path_build`), never the anchors. The number of
//! certificates is capped.

use berkit::Mode;
use berkit::tag::Class;
use berkit::tlv::{Limits, Tlv};
use std::fmt;

/// The most certificates read from one message.
pub const MAX_CERTIFICATES: usize = 64;

const LIMITS: Limits = Limits {
    max_depth: 12,
    max_content_length: 4 * 1024 * 1024,
};

/// Why a body is not a certs-only message. Nothing in it copies the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CmsError {
    /// Not well-formed BER, or not the structure of RFC 5652 3 and 5.1.
    Malformed,
    /// A `ContentInfo` of another content type than `id-signedData`.
    NotSignedData,
    /// The `SignedData` has signers or content: not the degenerate case of RFC 5652 5.2 paragraph 8.
    NotCertsOnly,
    /// The `SignedData` carries no `certificates` field, or no X.509 certificate in it.
    NoCertificates,
    /// More than [`MAX_CERTIFICATES`] certificates.
    TooMany,
}

impl fmt::Display for CmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "not a well-formed CMS ContentInfo with a SignedData",
            Self::NotSignedData => "the CMS content type is not signed-data",
            Self::NotCertsOnly => "the SignedData has signers or content: not a certs-only message",
            Self::NoCertificates => "the SignedData carries no X.509 certificate",
            Self::TooMany => "the SignedData carries too many certificates",
        })
    }
}

impl std::error::Error for CmsError {}

/// The certificates of a certs-only message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertsOnly<'a> {
    /// The encoding of each X.509 `Certificate`, in the order of the message.
    pub certificates: Vec<&'a [u8]>,
    /// The `CertificateChoices` that are not an X.509 certificate (skipped).
    pub skipped: usize,
}

fn oid_content(arcs: &[u64]) -> Option<Vec<u8>> {
    let mut buf = [0u8; 32];
    let n = berkit::oid::encode_object_identifier_u64(arcs, &mut buf).ok()?;
    // The encoder writes the contents octets only, without the tag and length.
    buf.get(..n).map(<[u8]>::to_vec)
}

/// `id-signedData` `{ 1 2 840 113549 1 7 2 }` (RFC 5652 5.1) and `id-data` `{ 1 2 840 113549 1 7 1 }` (RFC 5652 4).
const ID_SIGNED_DATA: [u64; 7] = [1, 2, 840, 113_549, 1, 7, 2];
const ID_DATA: [u64; 7] = [1, 2, 840, 113_549, 1, 7, 1];

fn is_universal(t: &Tlv<'_>, number: u64) -> bool {
    let tag = t.tag();
    tag.class == Class::Universal && tag.number == number
}

fn is_oid(t: &Tlv<'_>, arcs: &[u64]) -> bool {
    is_universal(t, 6) && !t.is_constructed() && oid_content(arcs).is_some_and(|c| c == t.content())
}

fn children<'a>(t: &Tlv<'a>) -> Result<Vec<Tlv<'a>>, CmsError> {
    t.children()
        .map(|c| c.map_err(|_| CmsError::Malformed))
        .collect()
}

/// Read the certificates of the certs-only message `body` (BER or DER).
///
/// # Errors
/// [`CmsError`].
pub fn certificates_of(body: &[u8]) -> Result<CertsOnly<'_>, CmsError> {
    let ci = Tlv::parse_exact(body, Mode::Ber, &LIMITS).map_err(|_| CmsError::Malformed)?;
    if !is_universal(&ci, 16) || !ci.is_constructed() {
        return Err(CmsError::Malformed);
    }
    let parts = children(&ci)?;
    let [content_type, explicit] = parts.as_slice() else {
        return Err(CmsError::Malformed);
    };
    if !is_universal(content_type, 6) {
        return Err(CmsError::Malformed);
    }
    if !is_oid(content_type, &ID_SIGNED_DATA) {
        return Err(CmsError::NotSignedData);
    }
    let tag = explicit.tag();
    if tag.class != Class::ContextSpecific || tag.number != 0 || !tag.constructed {
        return Err(CmsError::Malformed);
    }
    let inner = children(explicit)?;
    let [signed] = inner.as_slice() else {
        return Err(CmsError::Malformed);
    };
    if !is_universal(signed, 16) || !signed.is_constructed() {
        return Err(CmsError::Malformed);
    }
    let fields = children(signed)?;
    // version, digestAlgorithms, encapContentInfo, [certificates], [crls], signerInfos
    if fields.len() < 4 {
        return Err(CmsError::Malformed);
    }
    if !is_universal(&fields[0], 2) || !is_universal(&fields[1], 17) {
        return Err(CmsError::Malformed);
    }
    let encap = &fields[2];
    if !is_universal(encap, 16) || !encap.is_constructed() {
        return Err(CmsError::Malformed);
    }
    let signers = &fields[fields.len() - 1];
    if !is_universal(signers, 17) || !signers.is_constructed() {
        return Err(CmsError::Malformed);
    }
    let mut certificates = None;
    for f in &fields[3..fields.len() - 1] {
        let t = f.tag();
        match (t.class, t.number) {
            (Class::ContextSpecific, 0) if certificates.is_none() && t.constructed => {
                certificates = Some(f);
            }
            (Class::ContextSpecific, 1) if t.constructed => {}
            _ => return Err(CmsError::Malformed),
        }
    }
    // RFC 5652 5.2 paragraph 8: id-data and no content; no signers.
    let encap_parts = children(encap)?;
    let degenerate = matches!(encap_parts.as_slice(), [t] if is_oid(t, &ID_DATA));
    if !degenerate || !children(signers)?.is_empty() {
        return Err(CmsError::NotCertsOnly);
    }
    let Some(set) = certificates else {
        return Err(CmsError::NoCertificates);
    };
    let mut out = CertsOnly {
        certificates: Vec::new(),
        skipped: 0,
    };
    for choice in children(set)? {
        let t = choice.tag();
        if t.class == Class::Universal && t.number == 16 && t.constructed {
            if out.certificates.len() == MAX_CERTIFICATES {
                return Err(CmsError::TooMany);
            }
            out.certificates.push(choice.encoding());
        } else if t.class == Class::ContextSpecific && t.number <= 3 {
            out.skipped += 1;
        } else {
            return Err(CmsError::Malformed);
        }
    }
    if out.certificates.is_empty() {
        return Err(CmsError::NoCertificates);
    }
    Ok(out)
}
