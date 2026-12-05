//! Fetching a CRL from a distribution point URI, and a small cache of what was fetched.
//!
//! RFC 5280 4.2.1.13 paragraph 5: an `http` or `https` URI points to one DER encoded CRL (RFC 2585), and the server
//! SHOULD say `application/pkix-crl` (RFC 2585 section 4, registration 4.2). So this module accepts
//! `application/pkix-crl` and `application/octet-stream` (and, the type being only a SHOULD, a response with no
//! `Content-Type` at all), refuses every other type and refuses PEM whatever the type says, and in any case reads
//! the body as a DER `CertificateList` before keeping it. The size is capped, and the CRL must be current at the
//! validation time (6.3.3 (a)) unless the caller says otherwise.

use std::collections::BTreeMap;
use std::fmt;

use x509kit::Policy;

use crate::http::{Client, HttpError, Request};
use crate::url::{Url, UrlError};

/// What a CRL request accepts.
pub const ACCEPT: &str = "application/pkix-crl, application/octet-stream";
/// The media types a CRL response may carry.
pub const MEDIA_TYPES: [&str; 2] = ["application/pkix-crl", "application/octet-stream"];

/// How a CRL is fetched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrlPolicy {
    /// The largest CRL read, in octets (default 16 MiB).
    pub max_len: usize,
    /// Refuse a CRL that is not current at the time given: `thisUpdate` after it, `nextUpdate` before it or absent
    /// (default `true`). With `false` the caller gets an expired CRL and `fetch_and_check` hands it on, where it only
    /// stands beside a current delta CRL (RFC 5280 6.3.3 (a) (1) (i)).
    pub require_current: bool,
    /// Accept a response without `Content-Type` (default `true`: 4.2.1.13 paragraph 5 says SHOULD).
    pub allow_missing_content_type: bool,
}

impl Default for CrlPolicy {
    fn default() -> Self {
        Self {
            max_len: 16 * 1024 * 1024,
            require_current: true,
            allow_missing_content_type: true,
        }
    }
}

/// A CRL read from a URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedCrl {
    /// The normalized URL it was asked of (the cache key).
    pub uri: String,
    /// The DER `CertificateList`.
    pub der: Vec<u8>,
    /// `thisUpdate`, seconds since the epoch.
    pub this_update: i64,
    /// `nextUpdate`, when the CRL has one.
    pub next_update: Option<i64>,
}

impl FetchedCrl {
    /// Current at `time`: `thisUpdate <= time <= nextUpdate`, as `CrlChecker` takes it (a CRL without `nextUpdate`
    /// is never current).
    #[must_use]
    pub fn is_current(&self, time: i64) -> bool {
        self.this_update <= time && self.next_update.is_some_and(|n| time <= n)
    }
}

/// Why a CRL was not fetched. Nothing in it copies what the server sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlError {
    /// An `ldap` URI (RFC 4516): not fetched by this build (`docs/notes/fetch.md`).
    Ldap,
    /// An `ftp` URI: never fetched.
    Ftp,
    /// The URI is not an `http` or `https` URL, nor an `ldap` or `ftp` one.
    UnsupportedScheme,
    /// The URI is not usable.
    Url(UrlError),
    /// The HTTP exchange failed.
    Http(HttpError),
    /// A status other than 200.
    Status(u16),
    /// `Content-Type` is not one a CRL has.
    ContentType,
    /// The body is PEM (RFC 5280 4.2.1.13 paragraph 5: a single DER encoded CRL).
    Pem,
    /// The body is not a CRL.
    NotACrl,
    /// `thisUpdate` is after the time.
    NotYetValid,
    /// `nextUpdate` is before the time.
    Stale,
    /// The CRL has no `nextUpdate`.
    NoNextUpdate,
}

impl fmt::Display for CrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ldap => "an ldap URI: not fetched",
            Self::Ftp => "an ftp URI: not fetched",
            Self::UnsupportedScheme => "the URI is not an http or https URL",
            Self::Url(_) => "the URI is not usable",
            Self::Http(_) => "the HTTP exchange failed",
            Self::Status(_) => "the server answered with another status than 200",
            Self::ContentType => "the content type is not a CRL's",
            Self::Pem => "the body is PEM, not DER",
            Self::NotACrl => "the body is not a CRL",
            Self::NotYetValid => "the CRL is not yet valid",
            Self::Stale => "the CRL has expired",
            Self::NoNextUpdate => "the CRL has no nextUpdate",
        })
    }
}

impl std::error::Error for CrlError {}

/// Fetch the CRL at `uri` and check it is a CRL, current at `time` when the policy says so.
///
/// # Errors
/// [`CrlError`].
pub fn fetch_crl(
    client: &Client,
    uri: &str,
    time: i64,
    policy: &CrlPolicy,
) -> Result<FetchedCrl, CrlError> {
    let url = Url::parse(uri).map_err(|e| match e {
        UrlError::Scheme => match crate::url::unsupported_scheme(uri) {
            crate::url::UnsupportedScheme::Ldap => CrlError::Ldap,
            crate::url::UnsupportedScheme::Ftp => CrlError::Ftp,
            crate::url::UnsupportedScheme::Other => CrlError::UnsupportedScheme,
        },
        e => CrlError::Url(e),
    })?;
    let response = client
        .send(&Request::get(&url, ACCEPT).with_max_body(policy.max_len))
        .map_err(CrlError::Http)?;
    if response.status != 200 {
        return Err(CrlError::Status(response.status));
    }
    match response.media_type() {
        Some(t) if MEDIA_TYPES.contains(&t.as_str()) => {}
        None if policy.allow_missing_content_type && response.header("content-type").is_none() => {}
        _ => return Err(CrlError::ContentType),
    }
    let crl = parse(&url, response.body, time, policy)?;
    Ok(crl)
}

/// Read `body` as the CRL fetched from `url`.
fn parse(url: &Url, body: Vec<u8>, time: i64, policy: &CrlPolicy) -> Result<FetchedCrl, CrlError> {
    if body.trim_ascii_start().starts_with(b"-----BEGIN") {
        return Err(CrlError::Pem);
    }
    let (this_update, next_update) = {
        let crl =
            x509kit::crl::read_crl_with(&body, &Policy::STRICT).map_err(|_| CrlError::NotACrl)?;
        (
            crl.tbs.this_update.unix,
            crl.tbs.next_update.map(|t| t.unix),
        )
    };
    let fetched = FetchedCrl {
        uri: url.text(),
        der: body,
        this_update,
        next_update,
    };
    if policy.require_current {
        if fetched.this_update > time {
            return Err(CrlError::NotYetValid);
        }
        match fetched.next_update {
            None => return Err(CrlError::NoNextUpdate),
            Some(n) if n < time => return Err(CrlError::Stale),
            Some(_) => {}
        }
    }
    Ok(fetched)
}

/// An in-memory cache of fetched CRLs keyed by the normalized URL. An entry is used while the CRL is current at the
/// time asked about (so its expiry is its `nextUpdate`), and the cache is bounded in entries and in octets: the CRLs
/// come from servers the certificates chose.
#[derive(Clone, Debug)]
pub struct CrlCache {
    entries: BTreeMap<String, FetchedCrl>,
    max_entries: usize,
    max_bytes: usize,
    bytes: usize,
}

impl Default for CrlCache {
    fn default() -> Self {
        Self::new(64, 64 * 1024 * 1024)
    }
}

impl CrlCache {
    /// A cache of at most `max_entries` CRLs and `max_bytes` octets of DER.
    #[must_use]
    pub const fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries,
            max_bytes,
            bytes: 0,
        }
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the cache holds nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The octets of DER held.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }

    /// The entry for `uri` if its CRL is current at `time`.
    #[must_use]
    pub fn get(&self, uri: &str, time: i64) -> Option<&FetchedCrl> {
        let key = Url::parse(uri).ok()?.text();
        self.entries.get(&key).filter(|c| c.is_current(time))
    }

    /// Drop the entries that are not current at `time`.
    pub fn purge(&mut self, time: i64) {
        let dead: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, c)| !c.is_current(time))
            .map(|(k, _)| k.clone())
            .collect();
        for k in dead {
            self.remove(&k);
        }
    }

    fn remove(&mut self, key: &str) {
        if let Some(old) = self.entries.remove(key) {
            self.bytes -= old.der.len();
        }
    }

    /// Keep `crl` (replacing the entry of its URI) when it is current at `time` and fits: the expired entries go
    /// first, then the ones that expire soonest, until it does. A CRL larger than the whole cache is not kept.
    pub fn insert(&mut self, crl: FetchedCrl, time: i64) -> bool {
        self.remove(&crl.uri);
        if !crl.is_current(time) || crl.der.len() > self.max_bytes || self.max_entries == 0 {
            return false;
        }
        self.purge(time);
        while self.entries.len() >= self.max_entries || self.bytes + crl.der.len() > self.max_bytes
        {
            let soonest = self
                .entries
                .iter()
                .min_by_key(|(_, c)| c.next_update.unwrap_or(i64::MIN))
                .map(|(k, _)| k.clone());
            match soonest {
                Some(k) => self.remove(&k),
                None => break,
            }
        }
        self.bytes += crl.der.len();
        self.entries.insert(crl.uri.clone(), crl);
        true
    }
}

/// [`fetch_crl`] through `cache`: a current entry is returned without a request, anything else is fetched and kept.
///
/// # Errors
/// As [`fetch_crl`].
pub fn fetch_cached(
    cache: &mut CrlCache,
    client: &Client,
    uri: &str,
    time: i64,
    policy: &CrlPolicy,
) -> Result<FetchedCrl, CrlError> {
    if let Some(hit) = cache.get(uri, time) {
        return Ok(hit.clone());
    }
    let fetched = fetch_crl(client, uri, time, policy)?;
    cache.insert(fetched.clone(), time);
    Ok(fetched)
}
