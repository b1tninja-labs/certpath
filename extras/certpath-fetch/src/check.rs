//! `fetch_and_check`: revocation status for a certification path from the network.
//!
//! For each certificate of the path (the anchor has none), in order:
//!
//! 1. the CRLs: the certificate's `cRLDistributionPoints` and `freshestCRL` give the URIs
//!    ([`certpath::crl_select::pointers`]); the CRLs already fetched (this call, or the cache) are laid against the
//!    certificate ([`certpath::crl_select::select`]), and what is missing (a complete CRL, a delta CRL, a newer one
//!    because `nextUpdate` has passed) is fetched from the URIs of the right distribution point, and for a delta CRL
//!    also from the `freshestCRL` of the complete CRL chosen (RFC 5280 6.3.3 (a), 5.2.6), until nothing is missing,
//!    nothing new arrives, or [`FetchOptions::max_rounds`] rounds were made;
//! 2. the OCSP answer: the responder URL is the certificate's `id-ad-ocsp` access location (or the caller's
//!    [`FetchOptions::responder`]), the request is built and sent ([`crate::ocsp`]) and the response is read by
//!    [`certpath::ocsp::check_response`], which verifies its signature, the responder's authority, the `CertID`, the
//!    nonce and the window.
//!
//! Then [`certpath::validate`] runs with a [`CrlChecker`] over everything fetched, so every rule of RFC 5280 6.3
//! is the core's: this module only gets the inputs. **Hard failure is the default** (RFC 5280 6.3.3: nothing
//! decided, `UNDETERMINED`): a certificate whose status could not be established fails the path with
//! `Reason::RevocationUnknown`. [`MissingInfo::SoftFail`] is the caller's explicit choice and never softens a
//! revocation.
//!
//! Which URL is fetched is decided by the certificates before they are validated, so the client's address policy
//! ([`crate::addr`]) applies: with the default [`crate::http::Config`] nothing is fetched from a loopback, private or
//! link-local address.

use crate::crl::{CrlCache, CrlError, CrlPolicy, FetchedCrl, fetch_cached};
use crate::http::Client;
use crate::ocsp::{
    NoncePolicy, OcspFetchError, OcspPolicy, build_request, fetch_response, responder_urls,
};
use crate::url::Url;
use certpath::crl_select::{self, CrlKind, Missing, PointerSource};
use certpath::names::dn_matches_with;
use certpath::ocsp::{DigestProvider, Expected, Issuer, Nonce};
use certpath::path_build::{self, Limits as BuildLimits};
use certpath::revocation::skips_status_check;
use certpath::{
    AssumeNotRevoked, CertView, CrlChecker, CrlInput, CrlSet, Inputs, MissingInfo, OcspRecord,
    OcspStatus, Output, SignatureVerifier, TrustAnchor, validate,
};
use x509kit::crl::{CrlExtension, IssuingDistributionPoint};
use x509kit::{Extension, Policy};

/// Which sources of status to use for each certificate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sources {
    /// CRLs and OCSP both: an answer that is revoked is final, and a good one stands in where no CRL decides
    /// (`certpath::CrlChecker`).
    #[default]
    Both,
    /// CRLs only.
    CrlOnly,
    /// OCSP only.
    OcspOnly,
}

/// The settings of [`fetch_and_check`].
#[derive(Clone, Copy, Debug)]
pub struct FetchOptions<'a> {
    /// What to do with a certificate whose status could not be established. **`HardFail`**, the default, fails the
    /// path. `SoftFail` treats it as not revoked; a revocation is never softened.
    pub missing: MissingInfo,
    /// The sources.
    pub sources: Sources,
    /// RFC 5280 6.3.1 (b) `use-deltas`.
    pub use_deltas: bool,
    /// How CRLs are fetched.
    pub crl: CrlPolicy,
    /// How OCSP exchanges are made.
    pub ocsp: OcspPolicy<'a>,
    /// The responder to ask for every certificate, instead of the one in its `authorityInfoAccess` ("other local
    /// configuration of the OCSP client", RFC 6960 A.1 paragraph 4). Needed for a certificate that has none.
    pub responder: Option<&'a str>,
    /// The freshness window in seconds for an OCSP answer without `nextUpdate`; with `None` such an answer is refused.
    pub ocsp_max_age: Option<i64>,
    /// Accept a delegated OCSP responder certificate without `id-pkix-ocsp-nocheck` (`Expected::accept_unchecked_responder`).
    pub accept_unchecked_responder: bool,
    /// CRLs to try for a certificate that names no distribution point (RFC 5280 6.3.3 paragraph 35: "any available CRLs
    /// not specified in a distribution point but issued by the certificate issuer"): local configuration, since no
    /// URI of the certificate names them. Tried, all of them, whenever a certificate without distribution points has
    /// no applicable complete CRL.
    pub extra_crl_uris: &'a [&'a str],
    /// Certificates that may be the issuer of an indirect CRL (a distribution point with a `cRLIssuer`, or a CRL with
    /// `indirectCRL`): the DER of each. The issuer's path to the anchor is built from them
    /// (`certpath::path_build`) and handed to the checker as a delegated CRL (`CrlInput::delegated`, RFC 5280 6.3.3
    /// (f)), its revocation information fetched too. Empty by default: an indirect CRL whose issuer is not found
    /// here is not used (the path then fails hard, as for any missing information).
    pub crl_issuers: &'a [&'a [u8]],
    /// The most rounds of select-and-fetch for one certificate (default 4).
    pub max_rounds: usize,
    /// The most CRLs fetched for one certificate (default 8): the number of requests a certificate can make is bounded.
    pub max_crls_per_certificate: usize,
}

impl Default for FetchOptions<'_> {
    fn default() -> Self {
        Self {
            missing: MissingInfo::HardFail,
            sources: Sources::Both,
            use_deltas: true,
            crl: CrlPolicy::default(),
            ocsp: OcspPolicy::default(),
            responder: None,
            ocsp_max_age: None,
            accept_unchecked_responder: false,
            extra_crl_uris: &[],
            crl_issuers: &[],
            max_rounds: 4,
            max_crls_per_certificate: 8,
        }
    }
}

/// An OCSP answer kept after it was verified: the owned form of [`OcspRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OcspAnswer {
    /// The DER of the certificate the answer is about.
    pub certificate: Vec<u8>,
    /// The status the responder gave.
    pub status: OcspStatus,
    /// `thisUpdate`.
    pub this_update: i64,
    /// `nextUpdate`.
    pub next_update: Option<i64>,
    /// The caller's window for an answer without `nextUpdate`.
    pub max_age: Option<i64>,
}

impl OcspAnswer {
    /// The record the core's checker consumes.
    #[must_use]
    pub fn record(&self) -> OcspRecord<'_> {
        OcspRecord {
            certificate: &self.certificate,
            status: self.status,
            this_update: self.this_update,
            next_update: self.next_update,
            max_age: self.max_age,
        }
    }
}

/// What happened for one certificate, for the caller's log. Nothing here copies what a server sent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The certificate skips the status check (`noRevAvail`, `ocsp-nocheck`).
    Skipped,
    /// The certificate has pointers that cannot be read.
    PointersUnreadable,
    /// The certificate names no CRL URI that can be fetched (no distribution point, or only `ldap`, `ftp` or
    /// directory names).
    NoCrlUri,
    /// A CRL was read from the cache or fetched.
    CrlObtained {
        /// The URI.
        uri: String,
        /// True when it came from the cache.
        cached: bool,
    },
    /// A CRL could not be fetched.
    CrlFailed {
        /// The URI.
        uri: String,
        /// Why.
        error: CrlError,
    },
    /// The certificate names no OCSP responder.
    NoResponder,
    /// An OCSP answer was fetched and verified.
    OcspObtained {
        /// The responder.
        url: String,
    },
    /// An OCSP exchange failed.
    OcspFailed {
        /// The responder.
        url: String,
        /// Why.
        error: OcspError,
    },
    /// A CRL is indirect (its distribution point names a `cRLIssuer`, or it asserts `indirectCRL`) and its issuer is
    /// not the issuer of the certificates it was fetched for: a path from the anchor to the CRL issuer was built and
    /// the CRL goes to the checker as a delegated CRL.
    CrlIssuerPath {
        /// The CRL's URI.
        uri: String,
        /// The certificates of that path.
        length: usize,
    },
    /// The same, and no path to the anchor could be built for the CRL issuer from [`FetchOptions::crl_issuers`] and
    /// the path: the CRL is not handed to the checker.
    CrlIssuerUnknown {
        /// The CRL's URI.
        uri: String,
    },
    /// What happened to a certificate of the path of a CRL issuer (the position counted in that path).
    OnIssuerPath {
        /// The URI of the indirect CRL whose issuer path it is.
        crl: String,
        /// The position in the issuer path.
        position: usize,
        /// What happened.
        event: Box<Event>,
    },
}

/// Why an OCSP answer was not obtained from one responder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspError {
    /// The request could not be built or the exchange failed.
    Fetch(OcspFetchError),
    /// The response was refused by the core's checker.
    Refused(certpath::ocsp::Error),
}

/// The certification path of the issuer of an indirect CRL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerPath {
    /// The index in [`Fetched::crls`] of the CRL.
    pub crl: usize,
    /// The DER of the certificates, in the order [`certpath::validate`] takes: the one the anchor issued first, the
    /// CRL issuer's certificate last.
    pub certificates: Vec<Vec<u8>>,
}

/// What was obtained for the whole path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fetched {
    /// The CRLs, deduplicated, in the order obtained.
    pub crls: Vec<FetchedCrl>,
    /// The verified OCSP answers.
    pub ocsp: Vec<OcspAnswer>,
    /// `(path index, what happened)`, in order.
    pub events: Vec<(usize, Event)>,
    /// `(index in crls, path index)`: the CRL was fetched for the certificate at that position of the path it was
    /// gathered for (the path of the call, or the path of the issuer of an indirect CRL, whose CRLs come after it).
    pub origins: Vec<(usize, usize)>,
    /// `(index in crls, path index)`: the same, for the CRLs fetched from a distribution point that names a `cRLIssuer`.
    pub via_crl_issuer: Vec<(usize, usize)>,
    /// The paths of the issuers of the indirect CRLs that are not the certificate issuer's: each such CRL is handed
    /// to the checker as `CrlInput::delegated` with its path.
    pub issuer_paths: Vec<IssuerPath>,
    /// The indices in `crls` of indirect CRLs whose issuer is not the certificate issuer's and for which no path to
    /// the anchor was found: they are not handed to the checker.
    pub refused_indirect: Vec<usize>,
}

impl Fetched {
    /// The certificates of each [`IssuerPath`] as slices, in the order of [`Fetched::issuer_paths`]: what
    /// [`CrlInput::delegated`] borrows.
    #[must_use]
    pub fn issuer_path_refs(&self) -> Vec<Vec<&[u8]>> {
        self.issuer_paths
            .iter()
            .map(|p| p.certificates.iter().map(Vec::as_slice).collect())
            .collect()
    }

    /// The CRLs as the checker takes them: an indirect CRL whose issuer is not the certificate issuer's goes in as
    /// [`CrlInput::delegated`] with the path of its issuer (`paths` is [`Fetched::issuer_path_refs`]); one whose
    /// issuer path was not found is withheld ([`Fetched::refused_indirect`]); any other is the CA's own
    /// ([`CrlInput::by_ca`]).
    #[must_use]
    pub fn crl_inputs<'a>(&'a self, paths: &'a [Vec<&'a [u8]>]) -> Vec<CrlInput<'a>> {
        let mut inputs = Vec::new();
        for (k, c) in self.crls.iter().enumerate() {
            if let Some(j) = self.issuer_paths.iter().position(|p| p.crl == k) {
                inputs.push(CrlInput::delegated(&c.der, &paths[j]));
            } else if !self.refused_indirect.contains(&k) {
                inputs.push(CrlInput::by_ca(&c.der));
            }
        }
        inputs
    }
}

/// The result of [`fetch_and_check`].
#[derive(Debug)]
pub struct Checked<'a> {
    /// What [`certpath::validate`] said over everything fetched.
    pub result: Result<Output<'a>, certpath::Error>,
    /// What was fetched.
    pub fetched: Fetched,
}

fn nonce_of(policy: &NoncePolicy<'_>) -> Result<(Option<Vec<u8>>, bool), OcspFetchError> {
    Ok(match policy {
        NoncePolicy::Off => (None, false),
        NoncePolicy::Prefer(src) | NoncePolicy::Require(src) => {
            let mut n = vec![0u8; crate::ocsp::NONCE_LEN];
            if !src.fill(&mut n) {
                return Err(OcspFetchError::Nonce);
            }
            (Some(n), matches!(policy, NoncePolicy::Require(_)))
        }
        NoncePolicy::Fixed(n) => (Some(n.to_vec()), false),
    })
}

/// How deep the issuers of indirect CRLs are followed: the issuer path of an indirect CRL of a certificate of the path
/// (1), and the issuer path of an indirect CRL of one of those certificates (2). The core's checker goes three
/// levels deep and no further (`certpath::crl`).
const MAX_NESTING: usize = 2;

/// What one fetching run holds together.
struct Gather<'g> {
    client: &'g Client,
    cache: &'g mut CrlCache,
    anchor: &'g TrustAnchor<'g>,
    inputs: &'g Inputs<'g>,
    verifier: &'g dyn SignatureVerifier,
    digests: &'g dyn DigestProvider,
    options: &'g FetchOptions<'g>,
}

/// Fetch what the revocation status of every certificate of `path` needs. See the module documentation.
///
/// `cache` keeps the CRLs between calls. `inputs.time` is the validation time every currency check uses.
#[allow(clippy::too_many_arguments)]
pub fn fetch_revocation(
    client: &Client,
    cache: &mut CrlCache,
    path: &[&[u8]],
    anchor: &TrustAnchor<'_>,
    inputs: &Inputs<'_>,
    verifier: &dyn SignatureVerifier,
    digests: &dyn DigestProvider,
    options: &FetchOptions<'_>,
) -> Fetched {
    let mut out = Fetched::default();
    let mut run = Gather {
        client,
        cache,
        anchor,
        inputs,
        verifier,
        digests,
        options,
    };
    run.gather(path, 0, &mut out);
    out
}

impl Gather<'_> {
    fn names(&self, a: x509kit::Name<'_>, b: x509kit::Name<'_>) -> bool {
        dn_matches_with(a, b, self.inputs.name_options()).unwrap_or(false)
    }

    /// The CRLs and OCSP answers of every certificate of `path`, then the issuer paths of the indirect CRLs this
    /// brought in (one level deeper each).
    fn gather(&mut self, path: &[&[u8]], depth: usize, out: &mut Fetched) {
        let policy = self.inputs.read_policy;
        let first_crl = out.crls.len();
        for (i, der) in path.iter().enumerate() {
            let Ok(view) = CertView::read(der, &policy) else {
                continue;
            };
            if skips_status_check(&view) {
                out.events.push((i, Event::Skipped));
                continue;
            }
            if self.options.sources != Sources::OcspOnly {
                crls_for(
                    self.client,
                    self.cache,
                    i,
                    &view,
                    self.inputs,
                    self.options,
                    out,
                );
            }
            if self.options.sources != Sources::CrlOnly {
                let issuer_view = if i == 0 {
                    None
                } else {
                    CertView::read(path[i - 1], &policy).ok()
                };
                let (issuer, key) = match &issuer_view {
                    Some(v) => (Issuer::from_certificate(v), v.spki()),
                    None => (Issuer::from_anchor(self.anchor), self.anchor.key()),
                };
                ocsp_for(
                    self.client,
                    i,
                    &view,
                    &issuer,
                    &key,
                    self.inputs,
                    self.verifier,
                    self.digests,
                    self.options,
                    out,
                );
            }
        }
        if self.options.sources != Sources::OcspOnly {
            self.indirect(path, first_crl, depth, out);
        }
    }

    /// The CRLs `first..` of `out` that are indirect and not issued by the issuer of a certificate of `path`: find
    /// the path of the CRL issuer to the anchor and fetch the revocation information of that path.
    fn indirect(&mut self, path: &[&[u8]], first: usize, depth: usize, out: &mut Fetched) {
        let policy = self.inputs.read_policy;
        for k in first..out.crls.len() {
            let der = out.crls[k].der.clone();
            let uri = out.crls[k].uri.clone();
            let Ok(crl) = x509kit::crl::read_crl_with(&der, &policy) else {
                continue;
            };
            let named = out.via_crl_issuer.iter().find(|(c, _)| *c == k).copied();
            if !(named.is_some() || asserts_indirect(&crl, &policy)) {
                continue;
            }
            // Whose CRL is it, for the certificates it was fetched for? The issuer's own (the CA's CRL, whatever it
            // asserts) or another's. A CRL fetched for several certificates can be both.
            let issuer = crl.tbs.issuer;
            let origins: Vec<usize> = out
                .origins
                .iter()
                .filter(|(c, _)| *c == k)
                .map(|(_, i)| *i)
                .collect();
            let is_own = |i: usize| {
                path.get(i)
                    .and_then(|d| CertView::read(d, &policy).ok())
                    .is_some_and(|v| self.names(issuer, v.issuer()))
            };
            if !origins.is_empty() && origins.iter().all(|&i| is_own(i)) {
                continue;
            }
            let any_own = origins.iter().any(|&i| is_own(i));
            let origin = origins.first().copied().unwrap_or(0);
            let Some(certificates) = self.issuer_path(issuer, path) else {
                out.events.push((origin, Event::CrlIssuerUnknown { uri }));
                if !any_own {
                    out.refused_indirect.push(k);
                }
                continue;
            };
            out.events.push((
                origin,
                Event::CrlIssuerPath {
                    uri: uri.clone(),
                    length: certificates.len(),
                },
            ));
            let refs: Vec<&[u8]> = certificates.iter().map(Vec::as_slice).collect();
            if depth < MAX_NESTING {
                let before = out.events.len();
                self.gather(&refs, depth + 1, out);
                let tail = out.events.split_off(before);
                for (position, event) in tail {
                    out.events.push((
                        origin,
                        Event::OnIssuerPath {
                            crl: uri.clone(),
                            position,
                            event: Box::new(event),
                        },
                    ));
                }
            }
            out.issuer_paths.push(IssuerPath {
                crl: k,
                certificates,
            });
        }
    }

    /// A path from the anchor to a certificate whose subject is `crl_issuer`, built from [`FetchOptions::crl_issuers`]
    /// and the certificates of `path` and validated (revocation not asked: the checker checks it, with the CRLs
    /// fetched for the path).
    fn issuer_path(&self, crl_issuer: x509kit::Name<'_>, path: &[&[u8]]) -> Option<Vec<Vec<u8>>> {
        let policy = self.inputs.read_policy;
        let views: Vec<CertView<'_>> = self
            .options
            .crl_issuers
            .iter()
            .chain(path.iter())
            .filter_map(|d| CertView::read(d, &policy).ok())
            .collect();
        let anchors = [*self.anchor];
        let limits = BuildLimits {
            max_depth: 8,
            max_attempts: 8,
            max_steps: 256,
        };
        for candidate in views
            .iter()
            .filter(|v| self.names(v.subject(), crl_issuer))
            .take(8)
        {
            let found = path_build::find(candidate, &views, &anchors, self.inputs, &limits, |c| {
                let p = c.path();
                let verdict = validate(
                    &p,
                    &anchors[c.anchor],
                    self.inputs,
                    self.verifier,
                    &AssumeNotRevoked,
                );
                (verdict.map(|_| ()), ())
            });
            if let Ok(f) = found {
                return Some(f.candidate.path().iter().map(|d| d.to_vec()).collect());
            }
        }
        None
    }
}

/// True when the CRL's `issuingDistributionPoint` asserts `indirectCRL` (RFC 5280 5.2.5).
fn asserts_indirect(crl: &x509kit::crl::CertificateList<'_>, policy: &Policy) -> bool {
    crl.tbs.extensions.iter().any(|e| match e {
        Extension::Parsed(ext) => matches!(
            CrlExtension::decode(&ext, policy),
            Ok(CrlExtension::IssuingDistributionPoint(
                IssuingDistributionPoint {
                    indirect_crl: true,
                    ..
                }
            ))
        ),
        Extension::Unparsed { .. } => false,
    })
}

/// One CRL by its alternative routes, and whether its distribution point names a `cRLIssuer`.
struct Group {
    uris: Vec<String>,
    crl_issuer: bool,
}

fn crls_for(
    client: &Client,
    cache: &mut CrlCache,
    index: usize,
    view: &CertView<'_>,
    inputs: &Inputs<'_>,
    options: &FetchOptions<'_>,
    out: &mut Fetched,
) {
    let time = inputs.time;
    let select_options = crl_select::Options {
        use_deltas: options.use_deltas,
        policy: inputs.read_policy,
    };
    let Ok(pointers) = crl_select::pointers(view) else {
        out.events.push((index, Event::PointersUnreadable));
        return;
    };
    if !pointers
        .uris
        .iter()
        .any(|p| crate::ocsp::is_fetchable(p.uri))
    {
        out.events.push((index, Event::NoCrlUri));
    }
    let mut pool: Vec<Vec<u8>> = Vec::new();
    let mut tried: Vec<String> = Vec::new();
    let mut fetched_here = 0usize;
    for _ in 0..options.max_rounds {
        let refs: Vec<&[u8]> = pool.iter().map(Vec::as_slice).collect();
        let Ok(selection) = crl_select::select(&refs, view, time, &select_options) else {
            break;
        };
        let groups = groups_to_fetch(&selection, &pointers, &pool, inputs, options);
        let mut progress = false;
        for group in groups {
            for uri in group.uris {
                if fetched_here >= options.max_crls_per_certificate {
                    break;
                }
                let key = Url::parse(&uri).map_or_else(|_| uri.clone(), |u| u.text());
                if tried.contains(&key) || !crate::ocsp::is_fetchable(&uri) {
                    continue;
                }
                tried.push(key);
                let cached = cache.get(&uri, time).is_some();
                match fetch_cached(cache, client, &uri, time, &options.crl) {
                    Ok(crl) => {
                        fetched_here += 1;
                        out.events.push((
                            index,
                            Event::CrlObtained {
                                uri: crl.uri.clone(),
                                cached,
                            },
                        ));
                        if !pool.contains(&crl.der) {
                            pool.push(crl.der.clone());
                            progress = true;
                        }
                        let k = if let Some(k) = out.crls.iter().position(|c| c.der == crl.der) {
                            k
                        } else {
                            out.crls.push(crl);
                            out.crls.len() - 1
                        };
                        if !out.origins.contains(&(k, index)) {
                            out.origins.push((k, index));
                        }
                        if group.crl_issuer && !out.via_crl_issuer.contains(&(k, index)) {
                            out.via_crl_issuer.push((k, index));
                        }
                        break;
                    }
                    Err(error) => out.events.push((index, Event::CrlFailed { uri, error })),
                }
            }
        }
        if !progress {
            break;
        }
    }
}

/// The URIs to try for what `selection` lacks, grouped: each group is one CRL by its alternative routes (RFC 5280
/// 4.2.1.13 paragraph 3), and the first URI of a group that gives a CRL ends the group. The configured URIs are
/// different CRLs, each its own group.
fn groups_to_fetch(
    selection: &crl_select::Selection,
    pointers: &crl_select::Pointers<'_>,
    pool: &[Vec<u8>],
    inputs: &Inputs<'_>,
    options: &FetchOptions<'_>,
) -> Vec<Group> {
    let plain = |uris: Vec<String>| Group {
        uris,
        crl_issuer: false,
    };
    let mut groups: Vec<Group> = Vec::new();
    for point in &selection.points {
        for m in &point.missing {
            match (m, point.distribution_point) {
                (Missing::CompleteCrl | Missing::CompleteCrlExpired, Some(d)) => {
                    groups.push(Group {
                        uris: uris_of(pointers, PointerSource::CrlDistributionPoints, d),
                        crl_issuer: pointers
                            .of_point(PointerSource::CrlDistributionPoints, d)
                            .any(|p| p.crl_issuer),
                    });
                }
                (Missing::CompleteCrl | Missing::CompleteCrlExpired, None) => {
                    groups.extend(
                        options
                            .extra_crl_uris
                            .iter()
                            .map(|u| plain(vec![(*u).to_owned()])),
                    );
                }
                (Missing::DeltaCrl | Missing::DeltaCrlExpired, _) => {
                    let mut seen_points: Vec<usize> = Vec::new();
                    for p in pointers.of_kind(CrlKind::Delta) {
                        if !seen_points.contains(&p.distribution_point) {
                            seen_points.push(p.distribution_point);
                            groups.push(plain(uris_of(
                                pointers,
                                PointerSource::CertificateFreshestCrl,
                                p.distribution_point,
                            )));
                        }
                    }
                    if let Some(c) = point.complete {
                        if let Ok(own) = crl_select::crl_pointers(&pool[c], &inputs.read_policy) {
                            let mut seen_points: Vec<usize> = Vec::new();
                            for p in &own.uris {
                                if !seen_points.contains(&p.distribution_point) {
                                    seen_points.push(p.distribution_point);
                                    groups.push(plain(uris_of(
                                        &own,
                                        PointerSource::CrlFreshestCrl,
                                        p.distribution_point,
                                    )));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    groups
}

/// The URIs of one distribution point of one extension, in encoded order.
fn uris_of(p: &crl_select::Pointers<'_>, source: PointerSource, point: usize) -> Vec<String> {
    p.of_point(source, point)
        .map(|p| p.uri.to_owned())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn ocsp_for(
    client: &Client,
    index: usize,
    view: &CertView<'_>,
    issuer: &Issuer<'_>,
    issuer_key: &x509kit::SubjectPublicKeyInfo<'_>,
    inputs: &Inputs<'_>,
    verifier: &dyn SignatureVerifier,
    digests: &dyn DigestProvider,
    options: &FetchOptions<'_>,
    out: &mut Fetched,
) {
    let urls: Vec<String> = match options.responder {
        Some(r) => vec![r.to_owned()],
        None => match responder_urls(view) {
            Some(list) => list
                .into_iter()
                .filter(|u| crate::ocsp::is_fetchable(u))
                .map(str::to_owned)
                .collect(),
            None => Vec::new(),
        },
    };
    if urls.is_empty() {
        out.events.push((index, Event::NoResponder));
        return;
    }
    for url in urls {
        match one_responder(
            client, view, issuer, issuer_key, &url, inputs, verifier, digests, options,
        ) {
            Ok(answer) => {
                out.events.push((index, Event::OcspObtained { url }));
                out.ocsp.push(answer);
                return;
            }
            Err(error) => out.events.push((index, Event::OcspFailed { url, error })),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn one_responder(
    client: &Client,
    view: &CertView<'_>,
    issuer: &Issuer<'_>,
    issuer_key: &x509kit::SubjectPublicKeyInfo<'_>,
    url: &str,
    inputs: &Inputs<'_>,
    verifier: &dyn SignatureVerifier,
    digests: &dyn DigestProvider,
    options: &FetchOptions<'_>,
) -> Result<OcspAnswer, OcspError> {
    let responder = Url::parse(url).map_err(|e| OcspError::Fetch(OcspFetchError::Url(e)))?;
    let (nonce, require) = nonce_of(&options.ocsp.nonce).map_err(OcspError::Fetch)?;
    let request = build_request(
        view.der(),
        issuer_key,
        options.ocsp.hash,
        nonce.as_deref(),
        digests,
    )
    .map_err(OcspError::Fetch)?;
    let body =
        fetch_response(client, &responder, &request, &options.ocsp).map_err(OcspError::Fetch)?;
    let mut expected = Expected::new(view.der(), *issuer, inputs.time);
    expected.nonce = match (&nonce, require) {
        (None, _) => Nonce::NotSent,
        (Some(n), false) => Nonce::Prefer(n),
        (Some(n), true) => Nonce::Require(n),
    };
    expected.max_age = options.ocsp_max_age;
    expected.accept_unchecked_responder = options.accept_unchecked_responder;
    expected.read_policy = inputs.read_policy;
    let checked = certpath::ocsp::check_response(&body, &expected, verifier, digests)
        .map_err(OcspError::Refused)?;
    let record = checked.record;
    Ok(OcspAnswer {
        certificate: view.der().to_vec(),
        status: record.status,
        this_update: record.this_update,
        next_update: record.next_update,
        max_age: record.max_age,
    })
}

/// Fetch the revocation information of `path` ([`fetch_revocation`]) and validate it ([`certpath::validate`]) with a
/// [`CrlChecker`] over what came back. Hard failure unless [`FetchOptions::missing`] says otherwise.
#[allow(clippy::too_many_arguments)]
pub fn fetch_and_check<'a>(
    client: &Client,
    cache: &mut CrlCache,
    path: &'a [&'a [u8]],
    anchor: &TrustAnchor<'a>,
    inputs: &Inputs<'a>,
    verifier: &'a dyn SignatureVerifier,
    digests: &dyn DigestProvider,
    options: &FetchOptions<'_>,
) -> Checked<'a> {
    let fetched = fetch_revocation(
        client, cache, path, anchor, inputs, verifier, digests, options,
    );
    // An indirect CRL whose issuer is not the certificate issuer goes in as a delegated CRL with the path of its
    // issuer (RFC 5280 6.3.3 (f)); one whose issuer path was not found is withheld; any other is the CA's own.
    let issuer_paths = fetched.issuer_path_refs();
    let crl_inputs = fetched.crl_inputs(&issuer_paths);
    let records: Vec<OcspRecord<'_>> = fetched.ocsp.iter().map(OcspAnswer::record).collect();
    let checker = CrlChecker::new(path, *anchor, inputs, verifier, CrlSet::new(&crl_inputs))
        .with_ocsp(&records)
        .with_use_deltas(options.use_deltas)
        .with_missing_info(options.missing);
    let result = validate(path, anchor, inputs, verifier, &checker);
    Checked { result, fetched }
}
