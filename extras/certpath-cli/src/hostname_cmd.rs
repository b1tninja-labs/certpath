//! `certpath hostname` and `certpath anchors`.

use std::io::Write;

use certpath::CertView;
use certpath::inputs::Inputs;

use crate::args::HostnameArgs;
use crate::input::{self, InputError, Kind, MAX_CERTS_TOTAL};
use crate::validate::{HostCheck, hostname_line};
use crate::{EXIT_INVALID, EXIT_USAGE, EXIT_VALID, show};

macro_rules! say {
    ($out:expr, $($t:tt)*) => {{ let _ = writeln!($out, $($t)*); }};
}

fn input_fail(err: &mut dyn Write, file: &str, e: InputError) -> u8 {
    say!(
        err,
        "certpath: error: {} {}",
        show::path(file),
        e.describe()
    );
    EXIT_USAGE
}

/// `certpath hostname --cert FILE (NAME | --ip ADDR)`: the first certificate of FILE against the name.
pub fn run(a: &HostnameArgs, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let (certs, _) = match input::load(&a.cert, Kind::Certificate) {
        Ok(c) => c,
        Err(e) => return input_fail(err, &a.cert, e),
    };
    let policy = Inputs::new(0).read_policy;
    let Some(der) = certs.first() else {
        return input_fail(err, &a.cert, InputError::NoObject);
    };
    let Ok(view) = CertView::read(der, &policy) else {
        say!(out, "hostname: the certificate is unreadable");
        return EXIT_INVALID;
    };
    let check = match (&a.name, &a.ip) {
        (Some(n), _) => HostCheck::Name(n.clone()),
        (_, Some(ip)) => {
            let Some(c) = HostCheck::ip(ip) else {
                say!(err, "certpath: error: --ip is not an IPv4 or IPv6 address");
                return EXIT_USAGE;
            };
            c
        }
        _ => return EXIT_USAGE,
    };
    let (line, ok) = hostname_line(&view, &check, !a.no_wildcards);
    say!(out, "{line}");
    if ok { EXIT_VALID } else { EXIT_INVALID }
}

/// `certpath anchors FILE...`: one line per certificate parsed.
pub fn anchors(files: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let policy = Inputs::new(0).read_policy;
    let mut total = 0usize;
    let mut bad = false;
    for f in files {
        let (certs, skipped) = match input::load(f, Kind::Certificate) {
            Ok(c) => c,
            Err(e) => return input_fail(err, f, e),
        };
        total += certs.len();
        if total > MAX_CERTS_TOTAL {
            say!(
                err,
                "certpath: error: more than 512 certificates in all the files"
            );
            return EXIT_USAGE;
        }
        if skipped > 0 {
            say!(
                out,
                "{}: {skipped} block(s) of another kind skipped",
                show::path(f)
            );
        }
        for (i, der) in certs.iter().enumerate() {
            if let Ok(v) = CertView::read(der, &policy) {
                let self_signed =
                    certpath::names::dn_matches(v.subject(), v.issuer()).unwrap_or(false);
                let val = v.validity();
                say!(
                    out,
                    "{}[{i}]: subject {}; {}; validity {} .. {}; key {}",
                    show::path(f),
                    show::name(v.subject(), false),
                    if self_signed {
                        "self-signed"
                    } else {
                        "issued by another name"
                    },
                    show::time(val.not_before),
                    show::time(val.not_after),
                    show::oid(v.spki().algorithm.oid),
                );
            } else {
                bad = true;
                say!(out, "{}[{i}]: unreadable certificate", show::path(f));
            }
        }
    }
    say!(out, "{total} certificate(s)");
    if bad { EXIT_INVALID } else { EXIT_VALID }
}
