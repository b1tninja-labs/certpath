//! The signature step, the verifier trait and the key handoff.
mod common;

use std::cell::Cell;

use certpath::sig::{self, ID_ALG_UNSIGNED};
use certpath::{CertView, Reason, SignatureRequest, SignatureVerifier, Step, Verdict, WorkingKey};
use common::{
    AcceptAll, Builder, Recording, T2027, anchor_of, fixture, oid, run, seq, table_for, tlv,
};
use x509kit::{Policy, SubjectPublicKeyInfo};

struct Fixed(Verdict, Cell<usize>);

impl SignatureVerifier for Fixed {
    fn verify(&self, _: &SignatureRequest<'_>) -> Verdict {
        self.1.set(self.1.get() + 1);
        self.0
    }
}

#[test]
fn verifier_trait_has_three_outcomes() {
    let root = fixture("root");
    let leaf = fixture("leaf");
    let int = fixture("int-ca");
    let anchor = anchor_of(&root);
    let path: [&[u8]; 2] = [&int, &leaf];
    let fixed = |v| Fixed(v, Cell::new(0));
    assert!(run(&path, &anchor, T2027, &fixed(Verdict::Accepted)).is_ok());
    let v = fixed(Verdict::Rejected);
    let e = run(&path, &anchor, T2027, &v).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
    assert_eq!(v.1.get(), 1, "the path stops at the first failure");
    let v = fixed(Verdict::Unsupported);
    let e = run(&path, &anchor, T2027, &v).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureUnsupported)
    );
    // The three outcomes are three distinguishable results.
    assert_ne!(Reason::SignatureRejected, Reason::SignatureUnsupported);
}

#[test]
fn signed_octets_are_the_input_tbs_encoding() {
    let root = fixture("root");
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let anchor = anchor_of(&root);
    let rec = Recording::default();
    run(&[&int, &leaf], &anchor, T2027, &rec).unwrap();
    let seen = rec.seen.borrow();
    assert_eq!(seen.len(), 2);
    let pol = Policy::STRICT;
    for (i, der) in [&int, &leaf].into_iter().enumerate() {
        let v = CertView::read(der, &pol).unwrap();
        // The exact tbsCertificate encoding from the input (a subslice of it, byte for byte) ...
        assert_eq!(seen[i].signed, v.tbs_der());
        assert!(
            der.windows(seen[i].signed.len())
                .any(|w| w == seen[i].signed.as_slice())
        );
        // ... the signatureValue contents, and the algorithm identifier of the certificate.
        assert_eq!(seen[i].signature, v.signature().unwrap());
        assert_eq!(seen[i].algorithm, v.signature_algorithm().encoding);
    }
    // The key each signature is checked under: the anchor's for the first, then the previous certificate's.
    let int_v = CertView::read(&int, &pol).unwrap();
    let root_v = CertView::read(&root, &pol).unwrap();
    assert_eq!(seen[0].key_spki, root_v.spki().encoding);
    assert_eq!(seen[1].key_spki, int_v.spki().encoding);
}

fn unsigned_cert(issuer: &str, subject: &str) -> Vec<u8> {
    let mut b = Builder::new(issuer, subject, 3);
    b.inner_alg = seq(&[&oid(ID_ALG_UNSIGNED)]);
    b.outer_alg = seq(&[&oid(ID_ALG_UNSIGNED)]);
    b.build()
}

#[test]
fn unsigned_algorithm_is_rejected() {
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let der = unsigned_cert("Anchor", "Leaf");
    // An accept-everything verifier is not consulted: id-alg-unsigned is never a valid signature (RFC 9925 4).
    let v = Fixed(Verdict::Accepted, Cell::new(0));
    let e = run(&[&der], &anchor, T2027, &v).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::UnsignedAlgorithm)
    );
    assert_eq!(v.1.get(), 0);
    // The same certificate with a signature algorithm that is not unsigned reaches the verifier.
    let signed = Builder::new("Anchor", "Leaf", 3).build();
    assert!(run(&[&signed], &anchor, T2027, &v).is_ok());
    assert_eq!(v.1.get(), 1);
}

#[test]
fn outer_and_inner_signature_algorithms_must_agree() {
    // RFC 5280 4.1.1.2: signatureAlgorithm is the same as the signature field of the tbsCertificate. The check is
    // x509kit's, at read time; certpath reports it as an unreadable certificate before any step.
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let mut b = Builder::new("Anchor", "Leaf", 3);
    b.outer_alg = seq(&[&oid(&[1, 3, 101, 113])]); // Ed448 against Ed25519
    let der = b.build();
    let e = run(&[&der], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!((e.step, e.reason), (Step::Reading, Reason::Unreadable));
    // Same OID, parameters present on one side only (an explicit NULL): also a disagreement.
    let mut b = Builder::new("Anchor", "Leaf", 3);
    b.outer_alg = seq(&[&oid(&[1, 3, 101, 112]), &tlv(0x05, &[])]);
    let der = b.build();
    let e = run(&[&der], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(e.reason, Reason::Unreadable);
}

fn dec(d: &[u8]) -> SubjectPublicKeyInfo<'_> {
    SubjectPublicKeyInfo::decode(d).unwrap()
}

fn spki_with(alg: &[u64], params: Option<&[u8]>) -> Vec<u8> {
    let oid_der = oid(alg);
    let mut parts: Vec<&[u8]> = vec![&oid_der];
    if let Some(p) = params {
        parts.push(p);
    }
    seq(&[&seq(&parts), &tlv(0x03, &[0, 1, 2, 3])])
}

#[test]
fn working_key_and_parameters_are_inherited_per_the_rule() {
    const DSA: &[u64] = &[1, 2, 840, 10040, 4, 1];
    const RSA: &[u64] = &[1, 2, 840, 113_549, 1, 1, 1];
    let params = seq(&[&tlv(0x02, &[7]), &tlv(0x02, &[9])]);
    let new_params = seq(&[&tlv(0x02, &[5])]);
    let null = [0x05, 0x00];
    let with_params = spki_with(DSA, Some(&params));
    let omitted = spki_with(DSA, None);
    let nulled = spki_with(DSA, Some(&null));
    let other_alg = spki_with(RSA, Some(&null));
    let ca = WorkingKey::from_spki(dec(&with_params));
    assert_eq!(ca.parameters, Some(params.as_slice()));
    // Non-null parameters of the subject are taken.
    let other = spki_with(DSA, Some(&new_params));
    assert_eq!(
        ca.handoff(dec(&other)).parameters,
        Some(new_params.as_slice())
    );
    // Omitted or NULL parameters with the same algorithm: the old parameters are kept.
    assert_eq!(
        ca.handoff(dec(&omitted)).parameters,
        Some(params.as_slice())
    );
    assert_eq!(ca.handoff(dec(&nulled)).parameters, Some(params.as_slice()));
    // With a different algorithm the parameters become null.
    let moved = ca.handoff(dec(&other_alg));
    assert_eq!(moved.parameters, None);
    // The key and algorithm are always the subject's.
    assert_eq!(moved.spki.encoding, other_alg.as_slice());
    assert!(x509kit::oids::is(&moved.algorithm, RSA));
    // A NULL in the starting key is null, not parameters; a chain through it inherits nothing.
    assert_eq!(WorkingKey::from_spki(dec(&nulled)).parameters, None);
    assert_eq!(
        WorkingKey::from_spki(dec(&nulled))
            .handoff(dec(&omitted))
            .parameters,
        None
    );
    // Parameters flow across more than one handoff while the algorithm stays the same.
    let two = ca.handoff(dec(&omitted)).handoff(dec(&nulled));
    assert_eq!(two.parameters, Some(params.as_slice()));
    let _ = sig::ID_ALG_UNSIGNED;
    let _ = table_for;
}

/// Stub for the open row that names this test in `ROADMAP.md`.
#[test]
#[ignore = "not implemented: tlskit adapter maps x509 algorithms"]
fn tlskit_adapter_maps_x509_algorithms() {
    unimplemented!("ROADMAP row, see `ROADMAP.md`");
}
