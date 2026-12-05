//! `--fetch-crl` and `--fetch-ocsp` (feature `fetch`, off by default): revocation data from the network through
//! `certpath-fetch`, with its defaults. Those defaults refuse every address that is not globally reachable (the URL is
//! chosen by whoever issued a certificate that is not yet validated), bound the redirects, the sizes and every wait,
//! and use plain HTTP only (the `https` feature of certpath-fetch is not enabled here). What is fetched is checked
//! like a file (`certpath::CrlChecker`, `certpath::ocsp`); the hard-fail default applies.

use certpath::{Inputs, MissingInfo, TrustAnchor};
use certpath_fetch::check::{FetchOptions, Fetched, Sources, fetch_revocation};
use certpath_fetch::crl::CrlCache;
use certpath_fetch::http::{Client, Config};
use certpath_fetch::issuers::{IssuerEvent, PoolOptions, fetch_issuer_pool};
use certpath_tlskit::TlskitDigests;

use crate::args::RevocationMode;
use crate::show;
use crate::validate::Context;

/// The most fetch events listed.
const MAX_EVENTS: usize = 20;

pub(crate) fn fetch<'p>(
    ctx: &Context<'p>,
    path: &[&'p [u8]],
    anchor: &TrustAnchor<'p>,
    notes: &mut Vec<String>,
) -> Option<Fetched> {
    if !ctx.fetch_crl && !ctx.fetch_ocsp {
        return None;
    }
    let client = Client::new(Config::default());
    let mut cache = CrlCache::default();
    let options = FetchOptions {
        sources: match (ctx.fetch_crl, ctx.fetch_ocsp) {
            (true, false) => Sources::CrlOnly,
            (false, true) => Sources::OcspOnly,
            _ => Sources::Both,
        },
        missing: if ctx.mode == RevocationMode::Soft {
            MissingInfo::SoftFail
        } else {
            MissingInfo::HardFail
        },
        // The issuer of an indirect CRL is looked for among the certificates of the pool.
        crl_issuers: &ctx.pool_ders,
        ..FetchOptions::default()
    };
    let fetched = fetch_revocation(
        &client,
        &mut cache,
        path,
        anchor,
        &ctx.inputs,
        ctx.verifier,
        &TlskitDigests,
        &options,
    );
    notes.push(format!(
        "fetched {} CRL(s) and {} OCSP answer(s)",
        fetched.crls.len(),
        fetched.ocsp.len()
    ));
    for (i, e) in fetched.events.iter().take(MAX_EVENTS) {
        notes.push(show::clip(&format!("fetch [{i}]: {e:?}")));
    }
    Some(fetched)
}

/// `--fetch-issuers`: the certificates the target's `caIssuers` locations (and theirs) give, for the pool. Untrusted:
/// they are only candidates for the path search, and the validation checks every signature from the anchor.
pub(crate) fn issuers(
    target: &[u8],
    pool: &[&[u8]],
    anchors: &[TrustAnchor<'_>],
    inputs: &Inputs<'_>,
    notes: &mut Vec<String>,
) -> Vec<Vec<u8>> {
    let client = Client::new(Config::default());
    let got = fetch_issuer_pool(
        &client,
        target,
        pool,
        anchors,
        inputs,
        &PoolOptions::default(),
    );
    notes.push(format!(
        "fetched {} issuer certificate(s) for the pool",
        got.fetched.len()
    ));
    for (i, e) in got.events.iter().take(MAX_EVENTS) {
        if !matches!(e, IssuerEvent::NoUri) {
            notes.push(show::clip(&format!("fetch issuers [{i}]: {e:?}")));
        }
    }
    got.fetched
}
