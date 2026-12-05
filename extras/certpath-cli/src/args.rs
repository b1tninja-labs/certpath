//! Hand-rolled argument parsing. Long options only, `--name value` or `--name=value`; a repeatable option is repeated
//! (`--anchor a.pem --anchor b.pem`). `--` ends the options; a lone `-` names standard input (the chain only).

/// A usage error: the message goes to standard error with exit code 2. It never copies file contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

fn usage(text: impl Into<String>) -> UsageError {
    UsageError(text.into())
}

/// What to do about revocation (`--revocation`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RevocationMode {
    /// Check when CRLs, OCSP responses or fetching are given; hard fail when information is missing.
    #[default]
    Auto,
    /// Always check; missing information fails the path.
    Hard,
    /// Check; missing information is treated as not revoked.
    Soft,
    /// Do not check.
    Off,
}

/// The arguments of `validate`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidateArgs {
    /// `--anchor` files.
    pub anchors: Vec<String>,
    /// `--intermediate` files.
    pub intermediates: Vec<String>,
    /// `--time`: `None` is now.
    pub time: Option<String>,
    /// `--hostname`.
    pub hostname: Option<String>,
    /// `--ip`.
    pub ip: Option<String>,
    /// `--no-wildcards`.
    pub no_wildcards: bool,
    /// `--policy` OIDs.
    pub policies: Vec<String>,
    /// `--explicit-policy`.
    pub explicit_policy: bool,
    /// `--crl` files.
    pub crls: Vec<String>,
    /// `--ocsp` files.
    pub ocsp: Vec<String>,
    /// `--ocsp-max-age` seconds.
    pub ocsp_max_age: Option<String>,
    /// `--revocation`.
    pub revocation: RevocationMode,
    /// `--strict-profile`.
    pub strict_profile: bool,
    /// `--teletex latin1`.
    pub teletex_latin1: bool,
    /// `--allow-sha1`.
    pub allow_sha1: bool,
    /// `--fetch-crl`.
    pub fetch_crl: bool,
    /// `--fetch-ocsp`.
    pub fetch_ocsp: bool,
    /// `--fetch-issuers`.
    pub fetch_issuers: bool,
    /// The chain file, `-` for standard input.
    pub chain: String,
}

/// The arguments of `hostname`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostnameArgs {
    /// `--cert`.
    pub cert: String,
    /// The name, unless `--ip`.
    pub name: Option<String>,
    /// `--ip`.
    pub ip: Option<String>,
    /// `--no-wildcards`.
    pub no_wildcards: bool,
}

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `help`, `--help`, or no arguments.
    Help,
    /// `--version`.
    Version,
    /// `validate`.
    Validate(Box<ValidateArgs>),
    /// `hostname`.
    Hostname(HostnameArgs),
    /// `anchors`.
    Anchors(Vec<String>),
}

/// One token of the command line after the subcommand.
enum Token {
    Flag(String, Option<String>),
    Positional(String),
}

struct Scanner<'a> {
    args: &'a [String],
    pos: usize,
    options_done: bool,
}

impl<'a> Scanner<'a> {
    const fn new(args: &'a [String]) -> Self {
        Self {
            args,
            pos: 0,
            options_done: false,
        }
    }

    fn next(&mut self) -> Option<Token> {
        let a = self.args.get(self.pos)?;
        self.pos += 1;
        if self.options_done || a == "-" || !a.starts_with("--") {
            return Some(Token::Positional(a.clone()));
        }
        if a == "--" {
            self.options_done = true;
            return self.next();
        }
        Some(match a[2..].split_once('=') {
            Some((n, v)) => Token::Flag(n.to_string(), Some(v.to_string())),
            None => Token::Flag(a[2..].to_string(), None),
        })
    }

    /// The value of `--name`: the part after `=`, else the next argument.
    fn value(&mut self, name: &str, inline: Option<String>) -> Result<String, UsageError> {
        if let Some(v) = inline {
            return Ok(v);
        }
        let v = self
            .args
            .get(self.pos)
            .ok_or_else(|| usage(format!("--{name} needs a value")))?;
        self.pos += 1;
        Ok(v.clone())
    }
}

fn no_value(name: &str, inline: Option<&String>) -> Result<(), UsageError> {
    match inline {
        Some(_) => Err(usage(format!("--{name} takes no value"))),
        None => Ok(()),
    }
}

fn set_once(slot: &mut Option<String>, name: &str, value: String) -> Result<(), UsageError> {
    if slot.is_some() {
        return Err(usage(format!("--{name} given twice")));
    }
    *slot = Some(value);
    Ok(())
}

/// Parse the arguments after the program name.
///
/// # Errors
/// [`UsageError`] for an unknown subcommand or option, a missing or repeated value and a missing required argument.
pub fn parse(args: &[String]) -> Result<Command, UsageError> {
    let Some((cmd, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    match cmd.as_str() {
        "help" | "--help" | "-h" => Ok(Command::Help),
        "--version" | "-V" | "version" => Ok(Command::Version),
        "validate" => parse_validate(rest),
        "hostname" => parse_hostname(rest),
        "anchors" => parse_anchors(rest),
        other => Err(usage(format!(
            "unknown command {other:?} (validate, hostname, anchors, help)"
        ))),
    }
}

fn parse_validate(rest: &[String]) -> Result<Command, UsageError> {
    let mut a = ValidateArgs::default();
    let mut chain: Option<String> = None;
    let mut s = Scanner::new(rest);
    while let Some(t) = s.next() {
        match t {
            Token::Positional(p) => {
                if chain.replace(p).is_some() {
                    return Err(usage("more than one chain file given"));
                }
            }
            Token::Flag(name, inline) => match name.as_str() {
                "anchor" => a.anchors.push(s.value(&name, inline)?),
                "intermediate" => a.intermediates.push(s.value(&name, inline)?),
                "crl" => a.crls.push(s.value(&name, inline)?),
                "ocsp" => a.ocsp.push(s.value(&name, inline)?),
                "policy" => a.policies.push(s.value(&name, inline)?),
                "time" => {
                    let v = s.value(&name, inline)?;
                    set_once(&mut a.time, &name, v)?;
                }
                "hostname" => {
                    let v = s.value(&name, inline)?;
                    set_once(&mut a.hostname, &name, v)?;
                }
                "ip" => {
                    let v = s.value(&name, inline)?;
                    set_once(&mut a.ip, &name, v)?;
                }
                "ocsp-max-age" => {
                    let v = s.value(&name, inline)?;
                    set_once(&mut a.ocsp_max_age, &name, v)?;
                }
                "revocation" => {
                    a.revocation = match s.value(&name, inline)?.as_str() {
                        "hard" => RevocationMode::Hard,
                        "soft" => RevocationMode::Soft,
                        "off" => RevocationMode::Off,
                        _ => return Err(usage("--revocation takes hard, soft or off")),
                    };
                }
                "teletex" => {
                    if s.value(&name, inline)? != "latin1" {
                        return Err(usage("--teletex takes latin1"));
                    }
                    a.teletex_latin1 = true;
                }
                "no-wildcards" => {
                    no_value(&name, inline.as_ref())?;
                    a.no_wildcards = true;
                }
                "explicit-policy" => {
                    no_value(&name, inline.as_ref())?;
                    a.explicit_policy = true;
                }
                "strict-profile" => {
                    no_value(&name, inline.as_ref())?;
                    a.strict_profile = true;
                }
                "allow-sha1" => {
                    no_value(&name, inline.as_ref())?;
                    a.allow_sha1 = true;
                }
                "fetch-crl" => {
                    no_value(&name, inline.as_ref())?;
                    a.fetch_crl = true;
                }
                "fetch-ocsp" => {
                    no_value(&name, inline.as_ref())?;
                    a.fetch_ocsp = true;
                }
                "fetch-issuers" => {
                    no_value(&name, inline.as_ref())?;
                    a.fetch_issuers = true;
                }
                _ => return Err(usage(format!("unknown option --{name} for validate"))),
            },
        }
    }
    if a.anchors.is_empty() {
        return Err(usage("validate needs at least one --anchor FILE"));
    }
    if a.hostname.is_some() && a.ip.is_some() {
        return Err(usage("--hostname and --ip are exclusive"));
    }
    a.chain =
        chain.ok_or_else(|| usage("validate needs a CHAIN file (or - for standard input)"))?;
    if a.chain == "-" && (a.anchors.iter().chain(&a.intermediates).any(|f| f == "-")) {
        return Err(usage("standard input can be read once"));
    }
    Ok(Command::Validate(Box::new(a)))
}

fn parse_hostname(rest: &[String]) -> Result<Command, UsageError> {
    let mut a = HostnameArgs::default();
    let mut cert: Option<String> = None;
    let mut name: Option<String> = None;
    let mut s = Scanner::new(rest);
    while let Some(t) = s.next() {
        match t {
            Token::Positional(p) => {
                if name.replace(p).is_some() {
                    return Err(usage("more than one NAME given"));
                }
            }
            Token::Flag(n, inline) => match n.as_str() {
                "cert" => {
                    let v = s.value(&n, inline)?;
                    set_once(&mut cert, &n, v)?;
                }
                "ip" => {
                    let v = s.value(&n, inline)?;
                    set_once(&mut a.ip, &n, v)?;
                }
                "no-wildcards" => {
                    no_value(&n, inline.as_ref())?;
                    a.no_wildcards = true;
                }
                _ => return Err(usage(format!("unknown option --{n} for hostname"))),
            },
        }
    }
    a.cert = cert.ok_or_else(|| usage("hostname needs --cert FILE"))?;
    match (&name, &a.ip) {
        (Some(_), Some(_)) => return Err(usage("give a NAME or --ip, not both")),
        (None, None) => return Err(usage("hostname needs a NAME or --ip ADDR")),
        _ => {}
    }
    a.name = name;
    Ok(Command::Hostname(a))
}

fn parse_anchors(rest: &[String]) -> Result<Command, UsageError> {
    let mut files = Vec::new();
    let mut s = Scanner::new(rest);
    while let Some(t) = s.next() {
        match t {
            Token::Positional(p) => files.push(p),
            Token::Flag(n, _) => return Err(usage(format!("unknown option --{n} for anchors"))),
        }
    }
    if files.is_empty() {
        return Err(usage("anchors needs at least one FILE"));
    }
    Ok(Command::Anchors(files))
}

/// The help text.
pub const HELP: &str = "\
certpath: RFC 5280 certification path validation from files

usage:
  certpath validate --anchor FILE [options] CHAIN
  certpath hostname --cert FILE (NAME | --ip ADDR) [--no-wildcards]
  certpath anchors FILE...
  certpath help | --version

validate options (repeat an option to give several values):
  --anchor FILE         trust anchor certificates (PEM or DER); at least one
  --intermediate FILE   extra intermediate certificates to build the path from
  --time RFC3339|now    validation time (default now)
  --hostname NAME       also verify the target's subjectAltName (RFC 9525)
  --ip ADDR             also verify an IP address instead of a name
  --no-wildcards        do not consider wildcard identifiers
  --policy OID          user-initial-policy-set member (default any policy)
  --explicit-policy     initial-explicit-policy
  --crl FILE            a CRL (PEM or DER); --ocsp FILE an OCSP response
  --revocation M        hard | soft | off (default: check iff CRLs/OCSP are given, hard)
  --ocsp-max-age SECS   freshness window of a response without nextUpdate
  --strict-profile      opt-in RFC 5280 profile checks
  --teletex latin1      read TeletexString names as ISO 8859-1
  --allow-sha1          accept sha1WithRSAEncryption signatures
  --fetch-crl, --fetch-ocsp   fetch revocation data (network; only in a build with the `fetch` feature)
  --fetch-issuers       fetch missing issuer certificates from caIssuers URIs (same feature)

CHAIN holds the target certificate first (then any others, in any order); - is standard input.
Exit codes: 0 valid, 1 invalid, 2 usage or unreadable input, 3 cannot decide (unsupported algorithm or construct).
";

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn parses_validate_with_repeats_and_equals() {
        let Ok(Command::Validate(a)) = parse(&v(&[
            "validate",
            "--anchor=a.pem",
            "--anchor",
            "b.pem",
            "--no-wildcards",
            "--revocation",
            "soft",
            "chain.pem",
        ])) else {
            panic!("did not parse")
        };
        assert_eq!(a.anchors, ["a.pem", "b.pem"]);
        assert!(a.no_wildcards);
        assert_eq!(a.revocation, RevocationMode::Soft);
        assert_eq!(a.chain, "chain.pem");
    }

    #[test]
    fn refuses_bad_command_lines() {
        for bad in [
            v(&["frob"]),
            v(&["validate", "chain.pem"]),
            v(&["validate", "--anchor", "a"]),
            v(&["validate", "--anchor", "a", "x", "y"]),
            v(&["validate", "--anchor"]),
            v(&["validate", "--anchor", "a", "--bogus", "c"]),
            v(&[
                "validate",
                "--anchor",
                "a",
                "--hostname",
                "h",
                "--ip",
                "::1",
                "c",
            ]),
            v(&[
                "validate", "--anchor", "a", "--time", "x", "--time", "y", "c",
            ]),
            v(&["validate", "--anchor", "a", "--revocation", "maybe", "c"]),
            v(&["validate", "--anchor", "a", "--teletex", "t61", "c"]),
            v(&["validate", "--anchor", "a", "--strict-profile=1", "c"]),
            v(&["hostname", "--cert", "c"]),
            v(&["hostname", "name"]),
            v(&["anchors"]),
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn double_dash_and_dash_are_positional() {
        let Ok(Command::Validate(a)) = parse(&v(&["validate", "--anchor", "a", "--", "--odd"]))
        else {
            panic!()
        };
        assert_eq!(a.chain, "--odd");
        let Ok(Command::Validate(a)) = parse(&v(&["validate", "--anchor", "a", "-"])) else {
            panic!()
        };
        assert_eq!(a.chain, "-");
        assert_eq!(parse(&[]), Ok(Command::Help));
    }
}
