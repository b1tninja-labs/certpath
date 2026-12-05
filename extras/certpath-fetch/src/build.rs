//! `fetch_and_build_and_check`: from a target certificate to a validated path, fetching what is missing on the way.
//!
//! 1. **Issuers**: the pool the caller has (the chain a server sent, a local store) is completed from the
//!    `id-ad-caIssuers` locations of the certificates whose issuer is not known ([`crate::issuers::fetch_issuer_pool`]).
//!    What is fetched is untrusted data that enters the pool and nothing else.
//! 2. **Paths**: [`certpath::path_build::find`] searches the pool for paths to the anchors, depth first with
//!    backtracking and a work budget (RFC 4158).
//! 3. **Revocation**: for each candidate path [`crate::check::fetch_and_check`] fetches the CRLs and OCSP answers of that
//!    path and validates it ([`certpath::validate`]); the first path that validates is the answer, and when none does
//!    the deepest failure is.
//!
//! The pool is built before the paths are known, because a path can only be found once its certificates are at hand;
//! the revocation information is fetched per candidate path, because it belongs to the path (a certificate on two
//! paths has two issuers). The CRL cache spares the second fetch of the same CRL. The result owns its data: the
//! certificates fetched live as long as the call, so the validation's `Output` cannot be returned; call
//! [`certpath::validate`] on [`BuildChecked::path`] again for it, or use the pieces ([`crate::issuers`],
//! `certpath::path_build`, [`crate::check`]) as the command line does.

use certpath::ocsp::DigestProvider;
use certpath::path_build::{self, Limits, NoPath};
use certpath::{CertView, Error, Inputs, SignatureVerifier, TrustAnchor};

use crate::check::{FetchOptions, Fetched, fetch_and_check};
use crate::crl::CrlCache;
use crate::http::Client;
use crate::issuers::{IssuerPool, PoolOptions, fetch_issuer_pool};

/// The settings of [`fetch_and_build_and_check`].
#[derive(Clone, Copy, Debug)]
pub struct BuildOptions<'a> {
    /// The revocation fetching of each candidate path. Its [`FetchOptions::crl_issuers`], when empty, is the whole
    /// pool, so that the issuer of an indirect CRL is looked for among the certificates known.
    pub fetch: FetchOptions<'a>,
    /// The caIssuers fetching budget.
    pub issuers: PoolOptions,
    /// Fetch caIssuers locations at all (default `true`). With `false` only the caller's pool is searched.
    pub fetch_issuers: bool,
    /// The work budget of the path search.
    pub limits: Limits,
}

impl Default for BuildOptions<'_> {
    fn default() -> Self {
        Self {
            fetch: FetchOptions::default(),
            issuers: PoolOptions::default(),
            fetch_issuers: true,
            limits: Limits::DEFAULT,
        }
    }
}

/// Why no valid path came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildFailure {
    /// No candidate path was validated: the reason is the search's.
    NoPath(NoPath),
    /// Candidate paths were validated and every one failed: the deepest failure.
    Invalid(Error),
}

/// What [`fetch_and_build_and_check`] found.
#[derive(Debug)]
pub struct BuildChecked {
    /// `Ok` when a path validated. Otherwise why not.
    pub result: Result<(), BuildFailure>,
    /// The DER of the path that validated, or of the deepest failure; the one the anchor issued first, the target
    /// last. Empty when no candidate path reached an anchor.
    pub path: Vec<Vec<u8>>,
    /// The index (in the slice of anchors) of the anchor of `path`.
    pub anchor: Option<usize>,
    /// A budget of the search ran out: the absence of a path is not established.
    pub exhausted: bool,
    /// The candidate paths validated.
    pub attempts: usize,
    /// The certificates fetched to complete the pool, with what happened.
    pub issuers: IssuerPool,
    /// What was fetched for the revocation status of `path`.
    pub revocation: Fetched,
}

/// Build the path of `target` from `pool` (completed from its caIssuers locations) to one of `anchors`, fetch the
/// revocation information of each candidate and validate. See the module documentation.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn fetch_and_build_and_check(
    client: &Client,
    cache: &mut CrlCache,
    target: &[u8],
    pool: &[&[u8]],
    anchors: &[TrustAnchor<'_>],
    inputs: &Inputs<'_>,
    verifier: &dyn SignatureVerifier,
    digests: &dyn DigestProvider,
    options: &BuildOptions<'_>,
) -> BuildChecked {
    let issuers = if options.fetch_issuers {
        fetch_issuer_pool(client, target, pool, anchors, inputs, &options.issuers)
    } else {
        IssuerPool::default()
    };
    let all: Vec<&[u8]> = pool
        .iter()
        .copied()
        .chain(issuers.fetched.iter().map(Vec::as_slice))
        .collect();
    let Ok(target_view) = CertView::read(target, &inputs.read_policy) else {
        return BuildChecked {
            result: Err(BuildFailure::Invalid(Error {
                step: certpath::Step::Reading,
                index: 0,
                reason: certpath::Reason::Unreadable,
            })),
            path: Vec::new(),
            anchor: None,
            exhausted: false,
            attempts: 0,
            issuers,
            revocation: Fetched::default(),
        };
    };
    let views: Vec<CertView<'_>> = all
        .iter()
        .filter_map(|d| CertView::read(d, &inputs.read_policy).ok())
        .collect();
    let mut fetch_options = options.fetch;
    if fetch_options.crl_issuers.is_empty() {
        fetch_options.crl_issuers = &all;
    }
    let search = path_build::find(
        &target_view,
        &views,
        anchors,
        inputs,
        &options.limits,
        |candidate| {
            let path = candidate.path();
            let checked = fetch_and_check(
                client,
                cache,
                &path,
                &anchors[candidate.anchor],
                inputs,
                verifier,
                digests,
                &fetch_options,
            );
            let verdict = checked.result.as_ref().map(|_| ()).map_err(|e| *e);
            (verdict, checked.fetched)
        },
    );
    let owned = |c: &path_build::Candidate<'_>| -> Vec<Vec<u8>> {
        c.path().iter().map(|d| d.to_vec()).collect()
    };
    let (result, path, anchor, exhausted, attempts, revocation) = match search {
        Ok(found) => (
            Ok(()),
            owned(&found.candidate),
            Some(found.candidate.anchor),
            false,
            found.attempts,
            found.value,
        ),
        Err(nf) => {
            let (result, path, anchor, revocation) = match nf.best {
                Some(best) => (
                    Err(match nf.reason {
                        NoPath::AllFailed => BuildFailure::Invalid(best.error),
                        other => BuildFailure::NoPath(other),
                    }),
                    owned(&best.candidate),
                    Some(best.candidate.anchor),
                    best.value,
                ),
                None => (
                    Err(BuildFailure::NoPath(nf.reason)),
                    Vec::new(),
                    None,
                    Fetched::default(),
                ),
            };
            (result, path, anchor, nf.exhausted, nf.attempts, revocation)
        }
    };
    BuildChecked {
        result,
        path,
        anchor,
        exhausted,
        attempts,
        issuers,
        revocation,
    }
}
