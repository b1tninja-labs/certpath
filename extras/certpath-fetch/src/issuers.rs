//! Fetching the certificates of a CA from the `id-ad-caIssuers` access locations of `authorityInfoAccess`
//! (RFC 5280 4.2.2.1), to fill the pool a path is built from (`certpath::path_build`; RFC 4158 6.3 recommends this,
//! "especially the HTTP transport").
//!
//! **What comes back is untrusted data.** The URL was chosen by the issuer of a certificate that is not yet
//! validated, the server answers as it likes, and nothing here decides trust: a fetched certificate enters the pool
//! of candidates and nowhere else. It is never a trust anchor, the path through it is validated like any other (the
//! signature of every fetched certificate is checked by `certpath::validate`, from the anchor), and a certificate
//! that does not belong simply leads to no path. The fetch itself is the client of [`crate::http`] with its address
//! policy (nothing that is not globally reachable by default, redirect targets included), size and time limits.
//!
//! * [`issuer_uris`] reads the `id-ad-caIssuers` locations: an `authorityInfoAccess` that cannot be read is `None`,
//!   never "no location" (fail closed).
//! * [`fetch_issuers`] fetches one URI. RFC 5280 4.2.2.1 paragraph 13: a single DER certificate, or a BER or DER
//!   "certs-only" CMS message ([`crate::cms`]); paragraph 14: a client MUST accept the certificate and SHOULD accept
//!   the message; paragraph 15: the media type is a hint (`application/pkix-cert` and `application/pkcs7-mime`, with
//!   the types servers use in practice) that the content decides. PEM is refused whatever the type says. `ldap` and
//!   `ftp` locations are refused with their own typed reason ([`IssuerError::Ldap`], [`IssuerError::Ftp`]):
//!   `docs/notes/fetch.md` says why.
//! * [`fetch_issuer_pool`] follows the gaps: for each certificate whose issuer is neither an anchor nor in the pool,
//!   fetch its issuers' locations, and again for what came back, within a budget of rounds, fetches and certificates.

use std::collections::BTreeSet;
use std::fmt;

use certpath::names::dn_matches_with;
use certpath::{CertView, Inputs, TrustAnchor};
use x509kit::{Decoded, GeneralName, Name, Policy, oids};

use crate::cms::{self, CmsError};
use crate::http::{Client, HttpError, Request};
use crate::url::{Url, UrlError};

/// What a caIssuers request accepts.
pub const ACCEPT: &str = "application/pkix-cert, application/pkcs7-mime, application/x-x509-ca-cert, application/octet-stream";
/// The media types a caIssuers response may carry: the two of RFC 5280 4.2.2.1 paragraph 15, and the ones servers use
/// for the same content (a hint only: the content decides).
pub const MEDIA_TYPES: [&str; 5] = [
    "application/pkix-cert",
    "application/pkcs7-mime",
    "application/x-pkcs7-mime",
    "application/x-x509-ca-cert",
    "application/octet-stream",
];

/// How one caIssuers URI is fetched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuerPolicy {
    /// The largest body read, in octets (default 1 MiB: a certificate is a few kilobytes, a bundle some tens).
    pub max_len: usize,
    /// Accept a response without `Content-Type` (default `true`: paragraph 15 says SHOULD).
    pub allow_missing_content_type: bool,
}

impl Default for IssuerPolicy {
    fn default() -> Self {
        Self {
            max_len: 1024 * 1024,
            allow_missing_content_type: true,
        }
    }
}

/// Why a caIssuers URI gave no certificate. Nothing in it copies what the server sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerError {
    /// An `ldap` URI (RFC 4516): not fetched by this build.
    Ldap,
    /// An `ftp` URI: never fetched.
    Ftp,
    /// Another scheme than `http` and `https`.
    UnsupportedScheme,
    /// The URI is not usable.
    Url(UrlError),
    /// The HTTP exchange failed.
    Http(HttpError),
    /// A status other than 200.
    Status(u16),
    /// `Content-Type` is none of [`MEDIA_TYPES`].
    ContentType,
    /// The body is PEM (paragraph 13: DER, or a CMS message).
    Pem,
    /// The body is neither a certificate nor a certs-only message.
    NotACertificate,
    /// The body is a CMS message that is not usable as certs-only (signers, content, too many certificates).
    Cms(CmsError),
    /// No certificate of the response reads as a certificate.
    NoUsableCertificate,
}

impl fmt::Display for IssuerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ldap => "an ldap location: not fetched",
            Self::Ftp => "an ftp location: not fetched",
            Self::UnsupportedScheme => "the URI is not an http or https URL",
            Self::Url(_) => "the URI is not usable",
            Self::Http(_) => "the HTTP exchange failed",
            Self::Status(_) => "the server answered with another status than 200",
            Self::ContentType => "the content type is not a certificate's",
            Self::Pem => "the body is PEM, not DER",
            Self::NotACertificate => "the body is not a certificate or a certs-only message",
            Self::Cms(_) => "the CMS message is not a usable certs-only message",
            Self::NoUsableCertificate => "no certificate in the response reads as one",
        })
    }
}

impl std::error::Error for IssuerError {}

/// The certificates one URI gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedIssuers {
    /// The normalized URL asked.
    pub uri: String,
    /// The DER of each certificate that reads, in the order of the response.
    pub certificates: Vec<Vec<u8>>,
    /// Members of a certs-only message that were skipped: not X.509 certificates, or certificates that do not read.
    pub skipped: usize,
}

/// The `id-ad-caIssuers` access locations of `cert` that are URIs, in encoded order, whatever their scheme.
/// `None` when `authorityInfoAccess` cannot be read (unparsed or undecodable): the absence of a location is then not
/// established. `Some(vec![])` is a certificate with none.
#[must_use]
pub fn issuer_uris<'a>(cert: &CertView<'a>) -> Option<Vec<&'a str>> {
    match cert.decoded(oids::AUTHORITY_INFO_ACCESS) {
        Ok(None) => Some(Vec::new()),
        Ok(Some((_, Decoded::AuthorityInfoAccess(aia)))) => Some(
            aia.iter()
                .filter(|d| oids::is(&d.access_method, oids::AD_CA_ISSUERS))
                .filter_map(|d| match d.access_location {
                    GeneralName::Uri(u) => Some(u),
                    _ => None,
                })
                .collect(),
        ),
        _ => None,
    }
}

/// Fetch the certificates at `uri`, read as certificates under `read_policy`.
///
/// # Errors
/// [`IssuerError`].
pub fn fetch_issuers(
    client: &Client,
    uri: &str,
    policy: &IssuerPolicy,
    read_policy: &Policy,
) -> Result<FetchedIssuers, IssuerError> {
    let url = Url::parse(uri).map_err(|e| match e {
        UrlError::Scheme => match crate::url::unsupported_scheme(uri) {
            crate::url::UnsupportedScheme::Ldap => IssuerError::Ldap,
            crate::url::UnsupportedScheme::Ftp => IssuerError::Ftp,
            crate::url::UnsupportedScheme::Other => IssuerError::UnsupportedScheme,
        },
        e => IssuerError::Url(e),
    })?;
    let response = client
        .send(&Request::get(&url, ACCEPT).with_max_body(policy.max_len))
        .map_err(IssuerError::Http)?;
    if response.status != 200 {
        return Err(IssuerError::Status(response.status));
    }
    match response.media_type() {
        Some(t) if MEDIA_TYPES.contains(&t.as_str()) => {}
        None if policy.allow_missing_content_type && response.header("content-type").is_none() => {}
        _ => return Err(IssuerError::ContentType),
    }
    let (certificates, skipped) = certificates_of_body(&response.body, read_policy)?;
    Ok(FetchedIssuers {
        uri: url.text(),
        certificates,
        skipped,
    })
}

/// The certificates of a caIssuers response body: the certificate itself, or the members of a certs-only message.
fn certificates_of_body(
    body: &[u8],
    read_policy: &Policy,
) -> Result<(Vec<Vec<u8>>, usize), IssuerError> {
    if body.trim_ascii_start().starts_with(b"-----BEGIN") {
        return Err(IssuerError::Pem);
    }
    if x509kit::read_with(body, read_policy).is_ok() {
        return Ok((vec![body.to_vec()], 0));
    }
    let message = match cms::certificates_of(body) {
        Ok(m) => m,
        Err(CmsError::Malformed | CmsError::NotSignedData) => {
            return Err(IssuerError::NotACertificate);
        }
        Err(e) => return Err(IssuerError::Cms(e)),
    };
    let mut skipped = message.skipped;
    let mut out: Vec<Vec<u8>> = Vec::new();
    for c in message.certificates {
        if x509kit::read_with(c, read_policy).is_ok() {
            if !out.iter().any(|o| o == c) {
                out.push(c.to_vec());
            }
        } else {
            skipped += 1;
        }
    }
    if out.is_empty() {
        return Err(IssuerError::NoUsableCertificate);
    }
    Ok((out, skipped))
}

/// The budget of [`fetch_issuer_pool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolOptions {
    /// How each URI is fetched.
    pub policy: IssuerPolicy,
    /// The most rounds of follow-the-gaps (default 4): the longest chain of fetched certificates is this many.
    pub max_rounds: usize,
    /// The most URIs fetched in all (default 16).
    pub max_fetches: usize,
    /// The most certificates the whole pool (the caller's and the fetched) may hold (default 64): fetching stops there.
    pub max_pool: usize,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            policy: IssuerPolicy::default(),
            max_rounds: 4,
            max_fetches: 16,
            max_pool: 64,
        }
    }
}

/// What happened while the pool was filled. Nothing here copies what a server sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuerEvent {
    /// The certificate has an `authorityInfoAccess` that cannot be read.
    Unreadable,
    /// The certificate names no `id-ad-caIssuers` location.
    NoUri,
    /// A URI gave certificates.
    Fetched {
        /// The URI.
        uri: String,
        /// How many certificates were new to the pool.
        added: usize,
        /// How many members were skipped.
        skipped: usize,
    },
    /// A URI gave nothing.
    Failed {
        /// The URI.
        uri: String,
        /// Why.
        error: IssuerError,
    },
    /// A budget of [`PoolOptions`] ran out.
    BudgetExhausted,
}

/// The certificates fetched to fill the gaps of a pool.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssuerPool {
    /// The DER of the fetched certificates that were not already known, in the order obtained. Untrusted.
    pub fetched: Vec<Vec<u8>>,
    /// `(index, event)`: the index counts the target as 0, then the caller's pool, then `fetched`, in that order.
    pub events: Vec<(usize, IssuerEvent)>,
}

/// Fill the gaps of the pool of `target`: for every certificate (the target, the pool, what was fetched) whose issuer
/// is neither the subject of an anchor nor of another certificate known, and which is not self-issued, fetch the
/// `id-ad-caIssuers` locations in order until one gives a certificate whose subject is that issuer; repeat for what
/// came back. Bounded by [`PoolOptions`]. It only collects: building the path and validating it is
/// `certpath::path_build` and `certpath::validate`, and a fetched certificate is not trusted by being here.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn fetch_issuer_pool(
    client: &Client,
    target: &[u8],
    pool: &[&[u8]],
    anchors: &[TrustAnchor<'_>],
    inputs: &Inputs<'_>,
    options: &PoolOptions,
) -> IssuerPool {
    let mut known: Vec<Vec<u8>> = std::iter::once(target)
        .chain(pool.iter().copied())
        .map(<[u8]>::to_vec)
        .collect();
    let first_fetched = known.len();
    let mut out = IssuerPool::default();
    let mut tried: BTreeSet<String> = BTreeSet::new();
    let mut fetches = 0usize;
    let mut examined = 0usize;
    let options_of_names = inputs.name_options();
    let names =
        move |a: Name<'_>, b: Name<'_>| dn_matches_with(a, b, options_of_names).unwrap_or(false);
    for _ in 0..options.max_rounds {
        let end = known.len();
        let mut progress = false;
        for idx in examined..end {
            let der = known[idx].clone();
            let Ok(view) = CertView::read(&der, &inputs.read_policy) else {
                continue;
            };
            // Covered: an anchor or a known certificate has the issuer's name (and a key identifier that does not say it
            // is another key: RFC 4158 5.3 makes identifiers hints, but a certificate that is plainly not the issuer
            // does not close the gap), or the certificate is self-issued.
            let covered = anchors.iter().any(|a| {
                names(a.name(), view.issuer())
                    && !a
                        .certificate()
                        .is_some_and(|c| certpath::profile::key_identifier_mismatch(&view, &c))
            }) || names(view.subject(), view.issuer())
                || known.iter().enumerate().any(|(k, d)| {
                    k != idx
                        && CertView::read(d, &inputs.read_policy).is_ok_and(|c| {
                            names(c.subject(), view.issuer())
                                && !certpath::profile::key_identifier_mismatch(&view, &c)
                        })
                });
            if covered {
                continue;
            }
            let Some(uris) = issuer_uris(&view) else {
                out.events.push((idx, IssuerEvent::Unreadable));
                continue;
            };
            if uris.is_empty() {
                out.events.push((idx, IssuerEvent::NoUri));
                continue;
            }
            let wanted = view.issuer();
            let mut owned: Vec<Vec<u8>> = Vec::new();
            for uri in uris {
                let key = Url::parse(uri).map_or_else(|_| uri.to_owned(), |u| u.text());
                if tried.contains(&key) {
                    continue;
                }
                if fetches >= options.max_fetches || known.len() + owned.len() >= options.max_pool {
                    out.events.push((idx, IssuerEvent::BudgetExhausted));
                    break;
                }
                tried.insert(key);
                fetches += 1;
                match fetch_issuers(client, uri, &options.policy, &inputs.read_policy) {
                    Ok(got) => {
                        let mut added = 0usize;
                        let mut answers = false;
                        for c in got.certificates {
                            if CertView::read(&c, &inputs.read_policy)
                                .is_ok_and(|v| names(v.subject(), wanted))
                            {
                                answers = true;
                            }
                            let new = !known.iter().chain(owned.iter()).any(|k| *k == c);
                            if new && known.len() + owned.len() < options.max_pool {
                                owned.push(c);
                                added += 1;
                            }
                        }
                        out.events.push((
                            idx,
                            IssuerEvent::Fetched {
                                uri: got.uri,
                                added,
                                skipped: got.skipped,
                            },
                        ));
                        if answers {
                            break;
                        }
                    }
                    Err(error) => out.events.push((
                        idx,
                        IssuerEvent::Failed {
                            uri: uri.to_owned(),
                            error,
                        },
                    )),
                }
            }
            if !owned.is_empty() {
                progress = true;
                for c in owned {
                    out.fetched.push(c.clone());
                    known.push(c);
                }
            }
        }
        examined = end;
        if !progress {
            break;
        }
    }
    debug_assert_eq!(known.len(), first_fetched + out.fetched.len());
    out
}
