//! The OID constants the path algorithm consults.

use x509kit::oids;

#[test]
fn extension_oids_match_rfc_5280() {
    // id-ce is { 2 5 29 } (RFC 5280 4.2.1 paragraph 2, read 2026-12-04) and each extension is an arc under it: the
    // numbers below are those of the rows of the matrix (basicConstraints 19 was re-read in 4.2.1.9 paragraph 6).
    let id_ce = [2u64, 5, 29];
    let expect: [(&[u64], u64); 9] = [
        (oids::BASIC_CONSTRAINTS, 19),
        (oids::KEY_USAGE, 15),
        (oids::SUBJECT_ALT_NAME, 17),
        (oids::POLICY_MAPPINGS, 33),
        (oids::NAME_CONSTRAINTS, 30),
        (oids::POLICY_CONSTRAINTS, 36),
        (oids::EXT_KEY_USAGE, 37),
        (oids::INHIBIT_ANY_POLICY, 54),
        (oids::CERTIFICATE_POLICIES, 32),
    ];
    for (arcs, last) in expect {
        assert_eq!(&arcs[..3], &id_ce);
        assert_eq!(arcs[3], last);
        assert_eq!(arcs.len(), 4);
    }
    assert_eq!(oids::ANY_POLICY, &[2, 5, 29, 32, 0]);
    assert_eq!(oids::ANY_EXTENDED_KEY_USAGE, &[2, 5, 29, 37, 0]);
    // RFC 9925 3.1 (read): id-alg-unsigned is { 1 3 6 1 5 5 7 6 36 }.
    assert_eq!(
        certpath::sig::ID_ALG_UNSIGNED,
        &[1, 3, 6, 1, 5, 5, 7, 6, 36]
    );
}
