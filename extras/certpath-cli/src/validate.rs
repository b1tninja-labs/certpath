//! `certpath validate`: load the files, build the path, run RFC 5280 6.1 with the real signature verifier and the
//! supplied revocation data, check the hostname, print the report and pick the exit code.
//!
//! The chain file holds the target first (the order of a TLS `certificate_list`); the other certificates of the chain
//! file and the `--intermediate` files are a pool. The path is built by `certpath::path_build` (RFC 4158): a depth-first
//! search over the pool by the RFC 5280 7.1 name match, with backtracking, every candidate path validated with the
//! real verifier and the revocation data, the first that validates taken and the deepest failure reported when none
//! does. A certificate of the pool is never an anchor.

use std::io::Write;
use std::net::IpAddr;

use certpath::hostname::{self, Options, Reference};
use certpath::ocsp::{Error as OcspError, Expected, Issuer, check_response};
use certpath::path_build::{self, Limits, NoPath};
use certpath::policy::UserPolicySet;
use certpath::revocation::RevocationStatus;
use certpath::{
    Assessment, AssumeNotRevoked, CertView, CrlChecker, CrlInput, CrlSet, Error, Inputs,
    MissingInfo, OcspRecord, Output, Reason, Step, TeletexMapping, TrustAnchor, validate,
};
use certpath_tlskit::{TlskitDigests, TlskitVerifier};

use crate::args::{RevocationMode, ValidateArgs};
use crate::input::{self, InputError, Kind, MAX_CERTS_TOTAL, MAX_FILES};
use crate::show;
use crate::{EXIT_CANNOT_DECIDE, EXIT_INVALID, EXIT_USAGE, EXIT_VALID, timefmt};

/// The most note lines printed (a note is a skipped file, an unreadable certificate, a response that matched nothing).
const MAX_NOTES: usize = 20;
/// The most policies or warnings listed.
const MAX_LISTED: usize = 20;
/// The most candidate paths validated (each with the revocation data, fetched when asked): the budget of the path search.
const MAX_PATHS_TRIED: usize = 16;

macro_rules! say {
    ($out:expr, $($t:tt)*) => {{ let _ = writeln!($out, $($t)*); }};
}

fn fail(err: &mut dyn Write, text: &str) -> u8 {
    say!(err, "certpath: error: {text}");
    EXIT_USAGE
}

fn input_fail(err: &mut dyn Write, file: &str, e: InputError) -> u8 {
    fail(err, &format!("{} {}", show::path(file), e.describe()))
}

/// The certificates of `files` of one kind, counted against the total cap.
fn load_all(
    files: &[String],
    kind: Kind,
    total: &mut usize,
    notes: &mut Vec<String>,
    err: &mut dyn Write,
) -> Result<Vec<(String, Vec<u8>)>, u8> {
    let mut all = Vec::new();
    for f in files {
        let (objs, skipped) = input::load(f, kind).map_err(|e| input_fail(err, f, e))?;
        *total += objs.len();
        if *total > MAX_CERTS_TOTAL {
            return Err(fail(err, "more than 512 objects in all the files"));
        }
        if skipped > 0 {
            notes.push(format!(
                "{}: {skipped} block(s) of another kind skipped",
                show::path(base(f))
            ));
        }
        all.extend(objs.into_iter().map(|o| (f.clone(), o)));
    }
    Ok(all)
}

fn base(path: &str) -> &str {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
}

fn parse_oid(text: &str) -> Option<Vec<u64>> {
    let arcs: Vec<u64> = text
        .split('.')
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                p.parse().ok()
            }
        })
        .collect::<Option<_>>()?;
    let valid = (2..=64).contains(&arcs.len()) && arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] <= 39);
    // anyPolicy is not a member of a user-initial-policy-set (RFC 5280 6.1.1 (c)): leave the option out for any policy.
    (valid && arcs != [2, 5, 29, 32, 0]).then_some(arcs)
}

/// What one try of the path with one candidate anchor produced.
struct Attempt<'p> {
    anchor: usize,
    result: Result<Output<'p>, Error>,
    assess: Option<Vec<Assessment>>,
    notes: Vec<String>,
}

pub(crate) struct Context<'p> {
    pub(crate) inputs: Inputs<'p>,
    anchors: &'p [CertView<'p>],
    crls: &'p [(String, Vec<u8>)],
    ocsp: &'p [(String, Vec<u8>)],
    ocsp_max_age: Option<i64>,
    pub(crate) mode: RevocationMode,
    pub(crate) verifier: &'p TlskitVerifier,
    pub(crate) fetch_crl: bool,
    pub(crate) fetch_ocsp: bool,
    /// The DER of every certificate the path was searched in (the pool, what was fetched): the certificates an
    /// indirect CRL's issuer is looked for among.
    #[cfg(feature = "fetch")]
    pub(crate) pool_ders: Vec<&'p [u8]>,
}

fn ocsp_error_note(file: &str, errors: &[OcspError]) -> String {
    let pick = errors
        .iter()
        .find(|e| !matches!(e, OcspError::NoMatchingResponse | OcspError::IssuerMismatch))
        .or(errors.first());
    match pick {
        Some(e) => format!(
            "ocsp {}: no certificate of the path accepted it ({e:?})",
            show::path(base(file))
        ),
        None => format!(
            "ocsp {}: nothing to check it against",
            show::path(base(file))
        ),
    }
}

#[allow(clippy::too_many_lines)]
fn attempt<'p>(
    ctx: &Context<'p>,
    path_views: &[CertView<'p>],
    path: &[&'p [u8]],
    anchor_idx: usize,
) -> Attempt<'p> {
    let anchor_view = &ctx.anchors[anchor_idx];
    let anchor = TrustAnchor::from_certificate(anchor_view);
    let time = ctx.inputs.time;
    let has_data = !ctx.crls.is_empty() || !ctx.ocsp.is_empty() || ctx.fetch_crl || ctx.fetch_ocsp;
    let checking = match ctx.mode {
        RevocationMode::Off => false,
        RevocationMode::Auto => has_data,
        RevocationMode::Hard | RevocationMode::Soft => true,
    };
    let mut notes = Vec::new();
    if ctx.mode == RevocationMode::Off && has_data {
        notes.push("revocation data was given and --revocation off ignores it".to_string());
    }
    if checking && !has_data {
        notes.push(if ctx.mode == RevocationMode::Soft {
            "revocation: no CRL, OCSP response or fetch was given; soft mode treats every certificate as not revoked"
        } else {
            "revocation: no CRL, OCSP response or fetch was given; hard mode fails the path"
        }.to_string());
    }

    let mut crl_inputs: Vec<CrlInput<'_>> =
        ctx.crls.iter().map(|(_, d)| CrlInput::by_ca(d)).collect();
    let mut records: Vec<OcspRecord<'_>> = Vec::new();
    for (file, resp) in ctx.ocsp {
        let mut errors = Vec::new();
        let mut matched = false;
        for (i, der) in path.iter().enumerate() {
            let issuer = if i == 0 {
                Issuer::from_anchor(&anchor)
            } else {
                Issuer::from_certificate(&path_views[i - 1])
            };
            let mut expected = Expected::new(der, issuer, time);
            expected.max_age = ctx.ocsp_max_age;
            expected.read_policy = ctx.inputs.read_policy;
            match check_response(resp, &expected, ctx.verifier, &TlskitDigests) {
                Ok(v) => {
                    notes.push(format!(
                        "ocsp {}: accepted for certificate [{i}]: {:?}",
                        show::path(base(file)),
                        v.record.status
                    ));
                    records.push(v.record);
                    matched = true;
                    break;
                }
                Err(e) => errors.push(e),
            }
        }
        if !matched {
            notes.push(ocsp_error_note(file, &errors));
        }
    }

    #[cfg(feature = "fetch")]
    let fetched = crate::fetch::fetch(ctx, path, &anchor, &mut notes);
    // An indirect CRL goes in as a delegated CRL with the path of its issuer, one whose issuer was not found is
    // withheld, any other is the CA's own (`Fetched::crl_inputs`).
    #[cfg(feature = "fetch")]
    let issuer_paths = fetched
        .as_ref()
        .map(certpath_fetch::check::Fetched::issuer_path_refs)
        .unwrap_or_default();
    #[cfg(feature = "fetch")]
    if let Some(f) = &fetched {
        crl_inputs.extend(f.crl_inputs(&issuer_paths));
        records.extend(f.ocsp.iter().map(certpath_fetch::check::OcspAnswer::record));
    }
    let _ = &mut crl_inputs;

    let checker = checking.then(|| {
        let missing = if ctx.mode == RevocationMode::Soft {
            MissingInfo::SoftFail
        } else {
            MissingInfo::HardFail
        };
        CrlChecker::new(
            path,
            anchor,
            &ctx.inputs,
            ctx.verifier,
            CrlSet::new(&crl_inputs),
        )
        .with_anchor_certificate(anchor_view.der())
        .with_ocsp(&records)
        .with_missing_info(missing)
    });
    let revocation: &dyn RevocationStatus = match &checker {
        Some(c) => c,
        None => &AssumeNotRevoked,
    };
    let result = validate(path, &anchor, &ctx.inputs, ctx.verifier, revocation);
    let assess = checker.as_ref().map(|c| {
        path_views
            .iter()
            .enumerate()
            .map(|(i, v)| c.assess(i, v, time))
            .collect()
    });
    Attempt {
        anchor: anchor_idx,
        result,
        assess,
        notes,
    }
}

/// The steps the report lists per certificate, in the order `validate` runs them.
const STEPS: [(Step, &str); 10] = [
    (Step::Profile, "profile"),
    (Step::Signature, "signature"),
    (Step::Validity, "validity"),
    (Step::Revocation, "revocation"),
    (Step::IssuerName, "issuer-name"),
    (Step::NameConstraints, "name-constraints"),
    (Step::Policy, "policy"),
    (Step::BasicConstraints, "basic-constraints"),
    (Step::PathLength, "path-length"),
    (Step::KeyUsage, "key-usage"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pass,
    Fail(Reason),
    NotReached,
}

fn position(step: Step) -> Option<usize> {
    STEPS
        .iter()
        .position(|(s, _)| *s == step)
        .or_else(|| (step == Step::Extensions).then_some(STEPS.len()))
}

fn state(index: usize, step: Step, failure: Option<&Error>) -> State {
    let Some(e) = failure else {
        return State::Pass;
    };
    if index < e.index {
        return State::Pass;
    }
    if index > e.index {
        return State::NotReached;
    }
    if e.step == step {
        return State::Fail(e.reason);
    }
    match (position(step), position(e.step)) {
        (Some(s), Some(f)) if s < f => State::Pass,
        _ => State::NotReached,
    }
}

const fn is_undecidable(r: Reason) -> bool {
    matches!(
        r,
        Reason::SignatureUnsupported
            | Reason::NameComparisonUnsupported
            | Reason::NameConstraintUnsupported
            | Reason::UnsupportedExtension
    )
}

fn assessment_text(a: Assessment) -> String {
    match a {
        Assessment::NotRevoked => "not revoked".to_string(),
        Assessment::Revoked(r) => format!("revoked, {r:?}"),
        Assessment::Undetermined(c) => format!("undetermined, {c:?}"),
        _ => "unknown assessment".to_string(),
    }
}

#[allow(clippy::too_many_lines)]
fn report_path(
    out: &mut dyn Write,
    views: &[CertView<'_>],
    anchor: &CertView<'_>,
    at: &Attempt<'_>,
    strict: bool,
    latin1: bool,
) {
    let failure = at.result.as_ref().err();
    say!(out, "anchor: {}", show::name(anchor.subject(), latin1));
    say!(
        out,
        "path: {} certificate(s), the one issued by the anchor first",
        views.len()
    );
    for (i, v) in views.iter().enumerate() {
        let role = if i + 1 == views.len() {
            "target"
        } else {
            "intermediate"
        };
        say!(out, "[{i}] {role}");
        say!(out, "    subject:   {}", show::name(v.subject(), latin1));
        say!(out, "    issuer:    {}", show::name(v.issuer(), latin1));
        say!(out, "    serial:    {}", show::hex(v.serial_number()));
        let val = v.validity();
        say!(
            out,
            "    validity:  {} .. {}",
            show::time(val.not_before),
            show::time(val.not_after)
        );
        say!(
            out,
            "    signature-algorithm: {}",
            show::oid(v.signature_algorithm().oid)
        );
        for (step, name) in STEPS {
            if step == Step::Profile && !strict {
                continue;
            }
            let st = state(i, step, failure);
            let detail = if step == Step::Revocation {
                at.assess
                    .as_ref()
                    .and_then(|a| a.get(i))
                    .map(|a| assessment_text(*a))
            } else {
                None
            };
            let text = match (st, detail) {
                (State::Pass, Some(d))
                    if step == Step::Revocation && d.starts_with("undetermined") =>
                {
                    format!("pass ({d}; accepted by --revocation soft)")
                }
                (State::Pass, Some(d)) => format!("pass ({d})"),
                (State::Pass, None) if step == Step::Revocation => "not checked".to_string(),
                (State::Pass, None) => "pass".to_string(),
                (State::Fail(r), Some(d)) => format!("FAIL {r:?} ({d})"),
                (State::Fail(r), None) => format!("FAIL {r:?}"),
                (State::NotReached, _) => "not reached".to_string(),
            };
            say!(out, "    {name:<18} {text}");
        }
        let ext = state(i, Step::Extensions, failure);
        let ext_text = match ext {
            State::Pass => "pass".to_string(),
            State::Fail(r) => format!("FAIL {r:?}"),
            State::NotReached => "not reached".to_string(),
        };
        say!(out, "    {:<18} {ext_text}", "extensions");
    }
    if let Some(e) = failure {
        if position(e.step).is_none() {
            say!(
                out,
                "failed in step {:?} (certificate {}): {:?}",
                e.step,
                e.index,
                e.reason
            );
        }
    }
}

fn report_policy(out: &mut dyn Write, o: &Output<'_>) {
    let p = &o.policy;
    say!(
        out,
        "policy: explicit-policy-indicator {}",
        p.explicit_policy_indicator
    );
    for (title, set) in [
        ("authority-constrained", &p.authority_constrained),
        ("user-constrained", &p.user_constrained),
    ] {
        let list: Vec<String> = set
            .iter()
            .take(MAX_LISTED)
            .map(|e| show::oid_contents(e.policy.contents()))
            .collect();
        let more = set.len().saturating_sub(MAX_LISTED);
        let tail = if more > 0 {
            format!(" ... and {more} more")
        } else {
            String::new()
        };
        say!(
            out,
            "policy: {title}: {}{}{tail}",
            set.len(),
            if list.is_empty() {
                String::new()
            } else {
                format!(" [{}]", list.join(", "))
            }
        );
    }
}

pub(crate) enum HostCheck {
    Name(String),
    Ip(String, Vec<u8>),
}

impl HostCheck {
    /// An IP address given as text.
    pub(crate) fn ip(text: &str) -> Option<Self> {
        let octets = match text.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        Some(Self::Ip(text.to_string(), octets))
    }
}

fn host_check(args: &ValidateArgs) -> Result<Option<HostCheck>, String> {
    match (&args.hostname, &args.ip) {
        (Some(h), _) => Ok(Some(HostCheck::Name(h.clone()))),
        (_, Some(ip)) => HostCheck::ip(ip)
            .map(Some)
            .ok_or_else(|| "--ip is not an IPv4 or IPv6 address".to_string()),
        _ => Ok(None),
    }
}

/// The hostname verdict for `target`: the report line and whether it matched.
pub(crate) fn hostname_line(
    target: &CertView<'_>,
    check: &HostCheck,
    wildcards: bool,
) -> (String, bool) {
    let reference = match check {
        HostCheck::Name(n) => Reference::DnsU(n),
        HostCheck::Ip(_, o) => Reference::Ip(o),
    };
    let what = match check {
        HostCheck::Name(n) => show::clip(&format!("{n:?}")),
        HostCheck::Ip(t, _) => show::clip(&format!("{t:?}")),
    };
    match hostname::verify(target, &[reference], Options { wildcards }) {
        Ok(_) => (
            format!("hostname: {what} matches a subjectAltName identifier"),
            true,
        ),
        Err(e) => (
            format!("hostname: {what} does not verify: {e} ({e:?})"),
            false,
        ),
    }
}

fn print_notes(out: &mut dyn Write, notes: &[String]) {
    for n in notes.iter().take(MAX_NOTES) {
        say!(out, "note: {n}");
    }
    if notes.len() > MAX_NOTES {
        say!(out, "note: ... and {} more", notes.len() - MAX_NOTES);
    }
}

/// Run `certpath validate`. Returns the exit code.
#[allow(clippy::too_many_lines)]
pub fn run(a: &ValidateArgs, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    #[cfg(not(feature = "fetch"))]
    if a.fetch_crl || a.fetch_ocsp || a.fetch_issuers {
        return fail(
            err,
            "--fetch-crl, --fetch-ocsp and --fetch-issuers need a build with the `fetch` feature (cargo build --features fetch)",
        );
    }
    let files = a.anchors.len() + a.intermediates.len() + a.crls.len() + a.ocsp.len() + 1;
    if files > MAX_FILES {
        return fail(err, "more than 64 files named");
    }
    let time = match a.time.as_deref() {
        None | Some("now") => match timefmt::now() {
            Some(t) => t,
            None => return fail(err, "the clock is before 1970; give --time"),
        },
        Some(t) => match timefmt::parse_rfc3339(t) {
            Some(t) => t,
            None => {
                return fail(
                    err,
                    "--time is not an RFC 3339 date-time (2027-01-01T00:00:00Z) or `now`",
                );
            }
        },
    };
    let mut policy_arcs = Vec::new();
    for p in &a.policies {
        match parse_oid(p) {
            Some(arcs) => policy_arcs.push(arcs),
            None => return fail(err, "--policy is not a dotted-decimal object identifier"),
        }
    }
    let ocsp_max_age = match a.ocsp_max_age.as_deref().map(str::parse::<i64>) {
        None => None,
        Some(Ok(n)) if n >= 0 => Some(n),
        Some(_) => return fail(err, "--ocsp-max-age is not a number of seconds"),
    };
    let host = match host_check(a) {
        Ok(h) => h,
        Err(m) => return fail(err, &m),
    };

    let mut notes: Vec<String> = Vec::new();
    let mut total = 0usize;
    let anchors_raw = match load_all(&a.anchors, Kind::Certificate, &mut total, &mut notes, err) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let pool_raw = match load_all(
        &a.intermediates,
        Kind::Certificate,
        &mut total,
        &mut notes,
        err,
    ) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let chain_raw = match load_all(
        std::slice::from_ref(&a.chain),
        Kind::Certificate,
        &mut total,
        &mut notes,
        err,
    ) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let crls_raw = match load_all(&a.crls, Kind::Crl, &mut total, &mut notes, err) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let ocsp_raw = match load_all(&a.ocsp, Kind::OcspResponse, &mut total, &mut notes, err) {
        Ok(v) => v,
        Err(c) => return c,
    };

    let policy_refs: Vec<&[u64]> = policy_arcs.iter().map(Vec::as_slice).collect();
    let mut inputs = Inputs::new(time);
    if !policy_refs.is_empty() {
        inputs.policy.user_initial_policy_set = UserPolicySet::Set(&policy_refs);
    }
    inputs.policy.initial_explicit_policy = a.explicit_policy;
    inputs.strict_profile = a.strict_profile;
    if a.teletex_latin1 {
        inputs.teletex_mapping = TeletexMapping::Latin1;
    }
    let read_policy = inputs.read_policy;
    let latin1 = a.teletex_latin1;

    let mut anchor_views = Vec::new();
    for (f, der) in &anchors_raw {
        match CertView::read(der, &read_policy) {
            Ok(v) => anchor_views.push(v),
            Err(_) => notes.push(format!(
                "anchor file {}: a certificate is unreadable and is not used",
                show::path(base(f))
            )),
        }
    }
    if anchor_views.is_empty() {
        return fail(err, "no readable trust anchor certificate");
    }
    // `--fetch-issuers`: the pool is completed from the caIssuers locations of the certificates whose issuer is not
    // known. Untrusted data: it only joins the pool.
    #[cfg(feature = "fetch")]
    let issuer_raw: Vec<Vec<u8>> = match (a.fetch_issuers, chain_raw.first()) {
        (true, Some((_, target_der))) => {
            let others: Vec<&[u8]> = pool_raw
                .iter()
                .chain(chain_raw.iter().skip(1))
                .map(|(_, d)| d.as_slice())
                .collect();
            let anchor_set: Vec<TrustAnchor<'_>> = anchor_views
                .iter()
                .map(TrustAnchor::from_certificate)
                .collect();
            crate::fetch::issuers(target_der, &others, &anchor_set, &inputs, &mut notes)
        }
        _ => Vec::new(),
    };
    #[cfg(not(feature = "fetch"))]
    let issuer_raw: Vec<Vec<u8>> = Vec::new();
    let mut pool_views = Vec::new();
    for der in &issuer_raw {
        if let Ok(v) = CertView::read(der, &read_policy) {
            pool_views.push(v);
        }
    }
    for (f, der) in pool_raw.iter().chain(chain_raw.iter().skip(1)) {
        match CertView::read(der, &read_policy) {
            Ok(v) => pool_views.push(v),
            Err(_) => notes.push(format!(
                "{}: a certificate is unreadable and is not used to build the path",
                show::path(base(f))
            )),
        }
    }
    for (f, der) in &crls_raw {
        if x509kit::crl::read_crl_with(der, &read_policy).is_err() {
            notes.push(format!("crl {}: not a readable CRL", show::path(base(f))));
        }
    }

    say!(out, "certpath validate");
    say!(out, "time: {}", timefmt::format_unix(time));
    say!(
        out,
        "inputs: {} anchor(s), {} intermediate(s) and {} other chain certificate(s), {} CRL(s), {} OCSP response(s)",
        anchor_views.len(),
        pool_raw.len(),
        chain_raw.len().saturating_sub(1),
        crls_raw.len(),
        ocsp_raw.len()
    );

    let verifier = TlskitVerifier {
        allow_legacy: a.allow_sha1,
    };
    let wildcards = !a.no_wildcards;

    // The target: the first certificate of the chain file.
    let Some((_, target_der)) = chain_raw.first() else {
        return fail(err, "the chain file holds no certificate");
    };
    let Ok(target) = CertView::read(target_der, &read_policy) else {
        say!(out, "target: unreadable certificate");
        print_notes(out, &notes);
        say!(
            out,
            "verdict: INVALID step=Reading index=0 reason=Unreadable"
        );
        return EXIT_INVALID;
    };

    let mut host_ok = true;
    let mut host_text = None;
    if let Some(h) = &host {
        let (t, ok) = hostname_line(&target, h, wildcards);
        host_ok = ok;
        host_text = Some(t);
    }

    let anchor_set: Vec<TrustAnchor<'_>> = anchor_views
        .iter()
        .map(TrustAnchor::from_certificate)
        .collect();
    let ctx = Context {
        inputs,
        anchors: &anchor_views,
        crls: &crls_raw,
        ocsp: &ocsp_raw,
        ocsp_max_age,
        mode: a.revocation,
        verifier: &verifier,
        fetch_crl: a.fetch_crl,
        fetch_ocsp: a.fetch_ocsp,
        #[cfg(feature = "fetch")]
        pool_ders: pool_views.iter().map(CertView::der).collect(),
    };
    // `certpath::path_build`: depth first with backtracking over the pool; every candidate path is validated with
    // the revocation data (so that a path that fails is backed out of), the first valid one wins, and when none is
    // the deepest failure is what is reported.
    let limits = Limits {
        max_attempts: MAX_PATHS_TRIED,
        ..Limits::DEFAULT
    };
    let search = path_build::find(
        &target,
        &pool_views,
        &anchor_set,
        &ctx.inputs,
        &limits,
        |candidate| {
            let path = candidate.path();
            let at = attempt(&ctx, &candidate.certificates, &path, candidate.anchor);
            (at.result.as_ref().map(|_| ()).map_err(|e| *e), at)
        },
    );
    let (path_views, at) = match search {
        Ok(found) => (found.candidate.certificates, found.value),
        Err(not_found) => {
            if let Some(best) = not_found.best {
                if not_found.exhausted {
                    notes.push(format!(
                        "path search stopped at its budget after {} candidate path(s): the deepest failure is shown",
                        not_found.attempts
                    ));
                }
                (best.candidate.certificates, best.value)
            } else {
                say!(out, "target: {}", show::name(target.subject(), latin1));
                let why = match not_found.reason {
                    NoPath::TargetIsAnchor => {
                        "the target is itself a trust anchor: validate a certificate issued below it"
                            .to_string()
                    }
                    NoPath::TooLong => format!(
                        "the chain is longer than {} certificates",
                        ctx.inputs.max_path_len
                    ),
                    NoPath::NoIssuer {
                        position,
                        self_signed: true,
                    } => format!(
                        "certificate {position} from the target is self-signed and is not a trust anchor"
                    ),
                    NoPath::Exhausted => format!(
                        "the search stopped at its budget ({} certificates entered) before a path reached an anchor",
                        not_found.steps
                    ),
                    // AllFailed has a best failure; the rest is a missing issuer.
                    NoPath::NoIssuer { position, .. } => format!(
                        "no issuer of the certificate {position} from the target is among the anchors or the intermediates"
                    ),
                    _ => "no path reaches a trust anchor".to_string(),
                };
                say!(out, "path: cannot be built: {why}");
                if let Some(t) = &host_text {
                    say!(out, "{t}");
                }
                print_notes(out, &notes);
                say!(out, "verdict: INVALID (no path)");
                return EXIT_INVALID;
            }
        }
    };
    notes.extend(at.notes.iter().cloned());

    report_path(
        out,
        &path_views,
        &anchor_views[at.anchor],
        &at,
        a.strict_profile,
        latin1,
    );
    if let Ok(o) = &at.result {
        report_policy(out, o);
        for w in o.warnings.iter().take(MAX_LISTED) {
            say!(
                out,
                "warning: certificate [{}]: profile finding {}",
                w.index,
                w.finding.id()
            );
        }
        if o.warnings.len() > MAX_LISTED {
            say!(
                out,
                "warning: ... and {} more",
                o.warnings.len() - MAX_LISTED
            );
        }
    }
    if let Some(t) = &host_text {
        say!(out, "{t}");
    }
    print_notes(out, &notes);

    match (&at.result, host_ok) {
        (Ok(_), true) => {
            say!(out, "verdict: VALID");
            EXIT_VALID
        }
        (Ok(_), false) => {
            say!(out, "verdict: INVALID step=Hostname reason=Mismatch");
            EXIT_INVALID
        }
        (Err(e), host_ok) => {
            let undecided = is_undecidable(e.reason);
            if undecided && host_ok {
                say!(
                    out,
                    "verdict: CANNOT DECIDE step={:?} index={} reason={:?}",
                    e.step,
                    e.index,
                    e.reason
                );
                EXIT_CANNOT_DECIDE
            } else {
                say!(
                    out,
                    "verdict: INVALID step={:?} index={} reason={:?}",
                    e.step,
                    e.index,
                    e.reason
                );
                EXIT_INVALID
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_oids_are_dotted_decimal_with_valid_first_arcs() {
        assert_eq!(
            parse_oid("1.3.6.1.4.1.99999.2.1"),
            Some(vec![1, 3, 6, 1, 4, 1, 99999, 2, 1])
        );
        assert_eq!(parse_oid("2.999.1"), Some(vec![2, 999, 1]));
        for bad in [
            "",
            "1",
            "1.",
            ".1.2",
            "1..2",
            "3.1",
            "1.40",
            "0.40.1",
            "1.2.x",
            "1.2.-3",
            "2.5.29.32.0",
            "1.2.99999999999999999999999",
        ] {
            assert_eq!(parse_oid(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_unsupported_things_are_cannot_decide() {
        assert!(is_undecidable(Reason::SignatureUnsupported));
        assert!(is_undecidable(Reason::UnsupportedExtension));
        assert!(is_undecidable(Reason::NameConstraintUnsupported));
        assert!(is_undecidable(Reason::NameComparisonUnsupported));
        for r in [
            Reason::SignatureRejected,
            Reason::Revoked,
            Reason::RevocationUnknown,
            Reason::Expired,
            Reason::Unreadable,
        ] {
            assert!(!is_undecidable(r), "{r:?}");
        }
    }

    #[test]
    fn steps_before_the_failure_pass_and_after_it_are_not_reached() {
        let e = Error {
            step: Step::Revocation,
            index: 1,
            reason: Reason::Revoked,
        };
        assert!(state(0, Step::Revocation, Some(&e)) == State::Pass);
        assert!(state(1, Step::Signature, Some(&e)) == State::Pass);
        assert!(state(1, Step::Revocation, Some(&e)) == State::Fail(Reason::Revoked));
        assert!(state(1, Step::IssuerName, Some(&e)) == State::NotReached);
        assert!(state(2, Step::Signature, Some(&e)) == State::NotReached);
        assert!(state(2, Step::Signature, None) == State::Pass);
        // A step the report does not list (the inputs of 6.1.1) reaches no certificate's steps.
        let i = Error {
            step: Step::Inputs,
            index: 0,
            reason: Reason::EmptyPath,
        };
        assert!(state(0, Step::Signature, Some(&i)) == State::NotReached);
    }
}
