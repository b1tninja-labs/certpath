//! OCSP over HTTP: the request (RFC 6960 4.1.1, B.2), its transport (RFC 6960 A.1, A.2; RFC 9919 6), the responder's URL
//! from `authorityInfoAccess` (RFC 5280 4.2.2.1), and the answer handed to [`certpath::ocsp::check_response`].
//!
//! * The request is one `Request` (RFC 9919 3.1.1 paragraph 3), no `requestorName`, no signature, no
//!   `singleRequestExtensions` (paragraph 6), the `version` DEFAULT not encoded, and a `requestExtensions` holding
//!   only the nonce when one is asked for (paragraph 7, RFC 9654 2.1). The `CertID` hashes are SHA-256 by default
//!   (RFC 9919 3.1.1 paragraph 4; SHA-1 for a responder that needs it, paragraph 5), `hashAlgorithm` with the `NULL`
//!   parameters that OpenSSL writes (`docs/notes/oracles.md`).
//! * A request is sent with `GET` when the whole URL is 255 octets or fewer (RFC 9919 6 paragraph 1, which makes it a
//!   MUST), otherwise with `POST`: `application/ocsp-request`, the DER as the body. The `GET` form appends to the
//!   responder URL `/` and the **standard** base64 of the DER (RFC 4648 section 4), percent-encoded (RFC 9919 6
//!   paragraph 2 and its example: `+`, `/` and `=` become `%2B`, `%2F` and `%3D`). It is not base64url.
//! * The response must be `200` with `Content-Type: application/ocsp-response` (RFC 6960 A.2) and at most
//!   [`OcspPolicy::max_response`] octets.

use std::fmt::{self, Write as _};

use certpath::CertView;
use certpath::ocsp::{DigestProvider, NONCE_LENGTHS};
use x509kit::algorithms_more::{ID_SHA1, ID_SHA256};
use x509kit::{Decoded, GeneralName, HashAlgorithm, SubjectPublicKeyInfo, oids};

use crate::http::{Client, HttpError, Request};
use crate::url::{Scheme, Url, UrlError};

/// `application/ocsp-request`.
pub const REQUEST_MEDIA_TYPE: &str = "application/ocsp-request";
/// `application/ocsp-response`.
pub const RESPONSE_MEDIA_TYPE: &str = "application/ocsp-response";
/// The longest URL a request is sent as `GET` in (RFC 9919 6 paragraph 1).
pub const MAX_GET_URL: usize = 255;
/// The nonce length a requester that implements RFC 9654 uses at least (2.1 paragraph 2).
pub const NONCE_LEN: usize = 32;

/// The hash of the `CertID`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertIdHash {
    /// SHA-256 (RFC 9919 3.1.1 paragraph 4). The default.
    #[default]
    Sha256,
    /// SHA-1, for a legacy responder (RFC 9919 3.1.1 paragraph 5).
    Sha1,
}

/// Where a nonce comes from: a cryptographically strong source (RFC 9654 2.1 paragraph 5). `std` has none, so the
/// caller gives one; the `https` feature has `OsNonce`, over the operating system's entropy.
pub trait NonceSource {
    /// Fill `out` with random octets; `false` when the source failed (the request is then not made).
    fn fill(&self, out: &mut [u8]) -> bool;
}

/// Whether the request carries a nonce, and what a response without one means.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum NoncePolicy<'a> {
    /// No nonce (the default: RFC 9919 5 asks high-volume clients not to send one, so responses can be cached).
    Off,
    /// A nonce of [`NONCE_LEN`] octets from the source; a response that does not echo one is judged by time alone
    /// (`certpath::ocsp::Nonce::Prefer`).
    Prefer(&'a dyn NonceSource),
    /// As `Prefer`, and a response without the nonce is refused (`Nonce::Require`).
    Require(&'a dyn NonceSource),
    /// This nonce, given by the caller (1 to 128 octets), checked as `Prefer` is. For tests and for replaying a
    /// request.
    Fixed(&'a [u8]),
}

impl fmt::Debug for NoncePolicy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Off => "Off",
            Self::Prefer(_) => "Prefer",
            Self::Require(_) => "Require",
            Self::Fixed(_) => "Fixed",
        })
    }
}

/// Which HTTP method carries the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transport {
    /// `GET` when the URL is at most [`MAX_GET_URL`] octets, `POST` otherwise (RFC 9919 6 paragraph 1). The default.
    #[default]
    Auto,
    /// Always `GET`.
    Get,
    /// Always `POST`.
    Post,
}

/// How an OCSP exchange is made.
#[derive(Clone, Copy, Debug)]
pub struct OcspPolicy<'a> {
    /// The `CertID` hash.
    pub hash: CertIdHash,
    /// The nonce.
    pub nonce: NoncePolicy<'a>,
    /// The HTTP method.
    pub transport: Transport,
    /// The largest response read, in octets (default 1 MiB).
    pub max_response: usize,
}

impl Default for OcspPolicy<'_> {
    fn default() -> Self {
        Self {
            hash: CertIdHash::default(),
            nonce: NoncePolicy::Off,
            transport: Transport::default(),
            max_response: 1 << 20,
        }
    }
}

/// Why a request could not be built or sent, or its answer was not an OCSP response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspFetchError {
    /// The certificate could not be read.
    Certificate,
    /// The digest provider cannot compute the `CertID` hash.
    Digest,
    /// The nonce is not 1 to 128 octets, or the source failed.
    Nonce,
    /// The responder URL (or the `GET` URL made of it) is not an `http` or `https` URL.
    Url(UrlError),
    /// The HTTP exchange failed.
    Http(HttpError),
    /// A status other than 200.
    Status(u16),
    /// `Content-Type` is not `application/ocsp-response`.
    ContentType,
    /// The body is empty.
    Empty,
}

impl fmt::Display for OcspFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Certificate => "the certificate could not be read",
            Self::Digest => "the digest provider cannot hash",
            Self::Nonce => "the nonce is not usable",
            Self::Url(_) => "the responder URL is not usable",
            Self::Http(_) => "the HTTP exchange failed",
            Self::Status(_) => "the responder answered with another status than 200",
            Self::ContentType => "the content type is not application/ocsp-response",
            Self::Empty => "the response is empty",
        })
    }
}

impl std::error::Error for OcspFetchError {}

/// The URIs of the `id-ad-ocsp` access descriptions of a certificate's `authorityInfoAccess` (RFC 5280 4.2.2.1
/// paragraph 18, 19), in encoded order. Access methods other than `id-ad-ocsp`, and locations that are not URIs, are
/// skipped.
///
/// # Errors
/// `None` when the extension cannot be read (unparsed, or it does not decode): the absence of a responder is then not
/// established. `Some(vec![])` is a certificate with no OCSP responder.
#[must_use]
pub fn responder_urls<'a>(cert: &CertView<'a>) -> Option<Vec<&'a str>> {
    match cert.decoded(oids::AUTHORITY_INFO_ACCESS) {
        Ok(None) => Some(Vec::new()),
        Ok(Some((_, Decoded::AuthorityInfoAccess(aia)))) => Some(
            aia.iter()
                .filter(|d| oids::is(&d.access_method, oids::AD_OCSP))
                .filter_map(|d| match d.access_location {
                    GeneralName::Uri(u) => Some(u),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    }
}

fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![u8::try_from(len).unwrap_or(0)]
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        let mut out = vec![0x80 | u8::try_from(bytes.len() - skip).unwrap_or(0)];
        out.extend_from_slice(&bytes[skip..]);
        out
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn oid_der(arcs: &[u64]) -> Option<Vec<u8>> {
    let mut buf = [0u8; 32];
    let n = berkit::oid::encode_object_identifier_u64(arcs, &mut buf).ok()?;
    Some(tlv(0x06, &buf[..n]))
}

/// The DER `OCSPRequest` for `cert_der`, issued by the holder of `issuer_key` (RFC 6960 4.1.1; the key hash is over
/// the `subjectPublicKey` value without its unused-bits octet, errata 6166 and 6167, the name hash over the DER of
/// the certificate's `issuer` field).
///
/// # Errors
/// [`OcspFetchError::Certificate`], [`OcspFetchError::Digest`], [`OcspFetchError::Nonce`] (a nonce outside 1 to 128
/// octets).
pub fn build_request(
    cert_der: &[u8],
    issuer_key: &SubjectPublicKeyInfo<'_>,
    hash: CertIdHash,
    nonce: Option<&[u8]>,
    digests: &dyn DigestProvider,
) -> Result<Vec<u8>, OcspFetchError> {
    let cert = CertView::read(cert_der, &x509kit::Policy::STRICT)
        .map_err(|_| OcspFetchError::Certificate)?;
    if issuer_key.public_key.unused_bits() != 0 {
        return Err(OcspFetchError::Certificate);
    }
    let (algorithm, arcs) = match hash {
        CertIdHash::Sha256 => (HashAlgorithm::Sha256, ID_SHA256),
        CertIdHash::Sha1 => (HashAlgorithm::Sha1, ID_SHA1),
    };
    let hash_of = |data: &[u8]| -> Result<Vec<u8>, OcspFetchError> {
        let mut out = [0u8; 64];
        let n = digests
            .digest(&algorithm, data, &mut out)
            .filter(|n| (1..=64).contains(n))
            .ok_or(OcspFetchError::Digest)?;
        Ok(out[..n].to_vec())
    };
    let content = cert.issuer().content();
    let issuer_name = tlv(0x30, content);
    let name_hash = hash_of(&issuer_name)?;
    let key_hash = hash_of(issuer_key.public_key.data())?;
    let hash_algorithm = tlv(
        0x30,
        &[
            oid_der(arcs).ok_or(OcspFetchError::Digest)?,
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let cert_id = tlv(
        0x30,
        &[
            hash_algorithm,
            tlv(0x04, &name_hash),
            tlv(0x04, &key_hash),
            tlv(0x02, cert.serial_number()),
        ]
        .concat(),
    );
    let request_list = tlv(0x30, &tlv(0x30, &cert_id));
    let mut tbs = request_list;
    if let Some(n) = nonce {
        if !NONCE_LENGTHS.contains(&n.len()) {
            return Err(OcspFetchError::Nonce);
        }
        // Extension ::= SEQUENCE { extnID, extnValue OCTET STRING }, the value the DER of Nonce (RFC 9654 2.1).
        let extension = tlv(
            0x30,
            &[
                oid_der(certpath::ocsp::ID_PKIX_OCSP_NONCE).ok_or(OcspFetchError::Nonce)?,
                tlv(0x04, &tlv(0x04, n)),
            ]
            .concat(),
        );
        // requestExtensions [2] EXPLICIT Extensions
        tbs.extend(tlv(0xa2, &tlv(0x30, &extension)));
    }
    Ok(tlv(0x30, &tlv(0x30, &tbs)))
}

/// The octets of `data` in the standard base64 alphabet with padding (RFC 4648 section 4).
#[must_use]
pub fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `text` percent-encoded for a URI path segment: everything but the unreserved characters of RFC 3986 2.3, with
/// upper-case hexadecimal digits (RFC 3986 2.1).
#[must_use]
pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The URL of the `GET` form of a request (RFC 6960 A.1 paragraph 3, RFC 9919 6 paragraph 2): the responder's URL,
/// `/` unless it ends in one, and the percent-encoded base64 of the request.
///
/// # Errors
/// [`UrlError`] when the result is not a URL.
pub fn get_url(responder: &Url, request_der: &[u8]) -> Result<Url, UrlError> {
    let mut text = responder.text();
    if !text.ends_with('/') {
        text.push('/');
    }
    text.push_str(&percent_encode(&base64(request_der)));
    Url::parse(&text)
}

/// Send `request_der` to `responder` and return the body of the `application/ocsp-response` answer.
///
/// # Errors
/// [`OcspFetchError`].
pub fn fetch_response(
    client: &Client,
    responder: &Url,
    request_der: &[u8],
    policy: &OcspPolicy<'_>,
) -> Result<Vec<u8>, OcspFetchError> {
    let get = match policy.transport {
        Transport::Post => None,
        Transport::Get => Some(get_url(responder, request_der).map_err(OcspFetchError::Url)?),
        Transport::Auto => {
            let url = get_url(responder, request_der).map_err(OcspFetchError::Url)?;
            (url.text().len() <= MAX_GET_URL).then_some(url)
        }
    };
    let response = match &get {
        Some(url) => {
            client.send(&Request::get(url, RESPONSE_MEDIA_TYPE).with_max_body(policy.max_response))
        }
        None => client.send(
            &Request::post(
                responder,
                RESPONSE_MEDIA_TYPE,
                REQUEST_MEDIA_TYPE,
                request_der,
            )
            .with_max_body(policy.max_response),
        ),
    }
    .map_err(OcspFetchError::Http)?;
    if response.status != 200 {
        return Err(OcspFetchError::Status(response.status));
    }
    if response.media_type().as_deref() != Some(RESPONSE_MEDIA_TYPE) {
        return Err(OcspFetchError::ContentType);
    }
    if response.body.is_empty() {
        return Err(OcspFetchError::Empty);
    }
    Ok(response.body)
}

/// Is `url` one a client of this crate can send an OCSP request to: `http` or `https`.
#[must_use]
pub fn is_fetchable(uri: &str) -> bool {
    Url::parse(uri).is_ok_and(|u| matches!(u.scheme(), Scheme::Http | Scheme::Https))
}

/// A nonce source over the operating system's entropy (tlskit-io).
#[cfg(feature = "https")]
#[derive(Clone, Copy, Debug, Default)]
pub struct OsNonce;

#[cfg(feature = "https")]
impl NonceSource for OsNonce {
    fn fill(&self, out: &mut [u8]) -> bool {
        tlskit_io::os::fill_random(out).is_ok()
    }
}
