//! Shared test support: fixtures from the core crate's `tests/data`, a scratch directory outside the repository,
//! the command run in process or as the real binary, and golden-output comparison.
#![allow(dead_code, clippy::struct_field_names)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

/// 2027-01-01T00:00:00Z, inside the validity (2026 to 2036) of every generated chain.
pub const T2027: &str = "2027-01-01T00:00:00Z";
/// 2026-12-06T00:00:00Z, after the OCSP responses were made and before any of their `nextUpdate`.
pub const T_OCSP: &str = "2026-12-06T00:00:00Z";
/// 2005-01-01T00:00:00Z, inside RFC 5280 appendix C.
pub const T2005: &str = "2005-01-01T00:00:00Z";

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn data(rel: &str) -> Vec<u8> {
    let p = repo().join("tests/data").join(rel);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// What a run produced.
#[derive(Debug)]
pub struct Out {
    pub code: u8,
    pub out: String,
    pub err: String,
}

/// Run the command in process.
pub fn run(args: &[&str]) -> Out {
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = certpath_cli::run(&args, &mut o, &mut e);
    Out {
        code,
        out: String::from_utf8_lossy(&o).into_owned(),
        err: String::from_utf8_lossy(&e).into_owned(),
    }
}

/// Run the real binary, with `stdin` if given.
pub fn run_bin(args: &[&str], stdin: Option<&[u8]>) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_certpath"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn certpath");
    let mut sin = child.stdin.take().expect("stdin");
    let feed = stdin.map(<[u8]>::to_vec);
    let writer = std::thread::spawn(move || {
        if let Some(b) = feed {
            let _ = sin.write_all(&b);
        }
    });
    let o = child.wait_with_output().expect("wait");
    let _ = writer.join();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

static N: AtomicUsize = AtomicUsize::new(0);

/// A scratch directory in the system temp directory (never in the repository), removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        let d = std::env::temp_dir().join(format!(
            "certpath-cli-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&d).expect("scratch dir");
        Self(d)
    }

    pub fn write(&self, name: &str, bytes: &[u8]) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).expect("write scratch file");
        p.to_string_lossy().into_owned()
    }

    /// A PEM file of `label` blocks, one per DER object.
    pub fn pem(&self, name: &str, label: &str, ders: &[Vec<u8>]) -> String {
        let mut text = String::new();
        for d in ders {
            text.push_str(&pemkit::pem::encode(label, d).expect("encode"));
        }
        self.write(name, text.as_bytes())
    }

    /// A PEM file of certificates from fixtures under `tests/data`, in the order given.
    pub fn certs(&self, name: &str, fixtures: &[&str]) -> String {
        let ders: Vec<Vec<u8>> = fixtures.iter().map(|f| data(f)).collect();
        self.pem(name, "CERTIFICATE", &ders)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Compare the run with `tests/golden/<name>.txt`, or write it when `CERTPATH_CLI_BLESS` is set.
pub fn golden(name: &str, o: &Out) {
    let text = format!(
        "exit: {}\n--- stdout\n{}--- stderr\n{}",
        o.code, o.out, o.err
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{name}.txt"));
    if std::env::var_os("CERTPATH_CLI_BLESS").is_some() {
        std::fs::write(&path, &text).expect("write golden");
        return;
    }
    let want = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (CERTPATH_CLI_BLESS=1 writes it)", path.display()));
    let norm = |s: &str| s.replace("\r\n", "\n");
    assert_eq!(norm(&text), norm(&want), "golden {name}");
}
