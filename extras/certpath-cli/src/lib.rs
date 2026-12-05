//! The `certpath` command line, as a library so that the binary is a few lines and the tests can run it in process.
//!
//! `validate` verifies a certification path from files with the real signature verifier (`certpath-tlskit`), runs
//! RFC 5280 6.1, and optionally RFC 9525 hostname verification and revocation from CRL and OCSP files; `hostname`
//! checks one certificate's `subjectAltName`; `anchors` lists what a set of anchor files parses to. `docs/cli.md`
//! has the exit codes, the options and what is not done.
//!
//! Public data only: a file that holds a private key block is refused unparsed and unprinted. Every file, every
//! count and every printed field is bounded (`input` and `show`), and no input makes the library panic.

mod args;
mod hostname_cmd;
pub mod input;
pub mod show;
pub mod timefmt;
mod validate;

#[cfg(feature = "fetch")]
mod fetch;

use std::io::Write;

pub use args::{Command, HELP, HostnameArgs, RevocationMode, UsageError, ValidateArgs, parse};

/// Exit code: the path is valid (and the hostname, if asked, verifies).
pub const EXIT_VALID: u8 = 0;
/// Exit code: the path or the hostname is invalid.
pub const EXIT_INVALID: u8 = 1;
/// Exit code: usage error or unreadable input (also: a refused private key).
pub const EXIT_USAGE: u8 = 2;
/// Exit code: cannot decide (an unsupported algorithm, name form or extension).
pub const EXIT_CANNOT_DECIDE: u8 = 3;

/// Run the command line `args` (without the program name), writing the report to `out` and diagnostics to `err`.
/// Returns the exit code.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    match parse(args) {
        Err(UsageError(m)) => {
            let _ = writeln!(err, "certpath: usage: {m}");
            let _ = writeln!(err, "try `certpath help`");
            EXIT_USAGE
        }
        Ok(Command::Help) => {
            let _ = write!(out, "{HELP}");
            EXIT_VALID
        }
        Ok(Command::Version) => {
            let _ = writeln!(out, "certpath {}", env!("CARGO_PKG_VERSION"));
            EXIT_VALID
        }
        Ok(Command::Validate(a)) => validate::run(&a, out, err),
        Ok(Command::Hostname(a)) => hostname_cmd::run(&a, out, err),
        Ok(Command::Anchors(files)) => hostname_cmd::anchors(&files, out, err),
    }
}
