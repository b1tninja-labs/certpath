//! The sibling path dependencies resolve the way the CI workflow lays them out.

use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
        .replace("\r\n", "\n")
}

#[test]
fn path_dependencies_resolve_from_a_fresh_checkout() {
    // The manifest names the siblings by relative paths, and nothing else, and does not name tlskit.
    let manifest = read("Cargo.toml");
    assert!(manifest.contains("x509kit = { version = \"0.1.0\", path = \"../x509kit\" }"));
    let code: Vec<&str> = manifest
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    assert!(
        !code.iter().any(|l| l.contains("tlskit")),
        "the core crate does not depend on tlskit"
    );
    assert!(
        code.iter()
            .any(|l| l.trim()
                == "berkit = { version = \"0.1.0\", path = \"../berkit/crates/berkit\" }"),
        "berkit is named by its relative path (src/ocsp.rs reads DER directly)"
    );
    // The sibling the path names is a checkout beside this repository (this test runs only if it resolved).
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../x509kit/Cargo.toml");
    assert!(sibling.exists(), "{} is missing", sibling.display());
    // CI checks the repository out into certpath/ and each sibling beside it, in every job that runs cargo.
    let ci = read(".github/workflows/ci.yml");
    let cargo_jobs = ci.matches("working-directory: certpath").count();
    assert!(cargo_jobs > 0);
    let jobs = ci.matches("runs-on:").count();
    for sibling in ["x509kit", "berkit"] {
        let checkouts = ci
            .matches(&format!("repository: b1tninja-labs/{sibling}"))
            .count();
        assert_eq!(checkouts, jobs, "every job checks out {sibling}");
    }
    // Every sibling is public: no job reads a secret.
    assert_eq!(ci.matches("secrets.").count(), 0);
}
