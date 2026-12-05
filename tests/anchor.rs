//! Trust anchor information.
mod common;

use certpath::{AssumeNotRevoked, Inputs, Reason, Step, TrustAnchor, validate};
use common::{
    AcceptAll, Builder, T2027, anchor_from_parts, anchor_of, cn, ext, fixture, key_usage, run, seq,
    table_for,
};
use x509kit::Policy;

#[test]
fn anchor_from_four_values() {
    // The caller holds a trusted name and a key, not a certificate: it encodes the key and decodes it back.
    let root = fixture("root");
    let view = certpath::CertView::read(&root, &Policy::STRICT).unwrap();
    let name_der = {
        let subject = view.subject().content();
        common::tlv(0x30, subject)
    };
    let anchor = anchor_from_parts(&name_der, view.spki().encoding);
    let (int, leaf) = (fixture("int-ca"), fixture("leaf"));
    let table = table_for(&root, &[&int, &leaf]);
    assert!(run(&[&int, &leaf], &anchor, T2027, &table).is_ok());
    // A different trusted name does not chain.
    let other = cn("Somebody Else");
    let wrong_name = anchor_from_parts(&other, view.spki().encoding);
    let e = run(&[&int, &leaf], &wrong_name, T2027, &table).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::IssuerName, 0, Reason::IssuerMismatch)
    );
    // A different trusted key (same name) fails at the first signature: the verifier is asked with that key.
    let root2 = fixture("root2");
    let v2 = certpath::CertView::read(&root2, &Policy::STRICT).unwrap();
    let wrong_key = anchor_from_parts(&name_der, v2.spki().encoding);
    let e = run(&[&int, &leaf], &wrong_key, T2027, &table).unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Signature, 0, Reason::SignatureRejected)
    );
}

#[test]
fn anchor_from_a_certificate_uses_subject_and_key_only() {
    // The anchor certificate is expired, carries a critical extension nobody recognises and a signature that
    // verifies nowhere: none of that is examined. Only its subject and key are used.
    let mut b = Builder::new("Elsewhere", "Anchor CA", 7).ca(None);
    b.not_before = common::utc("000101000000Z");
    b.not_after = common::utc("010101000000Z");
    let b = b.with(ext(&[1, 3, 6, 1, 4, 1, 99999, 1], true, &[0x05, 0x00]));
    let anchor_der = b.build();
    let child = Builder::new("Anchor CA", "Child", 8).build();
    let anchor = anchor_of(&anchor_der);
    let seen = common::Recording::default();
    assert!(run(&[&child], &anchor, T2027, &seen).is_ok());
    let seen = seen.seen.borrow();
    // The key the verifier saw is the anchor certificate's own.
    let anchor_view = certpath::CertView::read(&anchor_der, &Policy::STRICT).unwrap();
    assert_eq!(seen[0].key_spki, anchor_view.spki().encoding);
    assert_eq!(anchor.name().content(), anchor_view.subject().content());
    assert_eq!(anchor.key().encoding, anchor_view.spki().encoding);
    // The anchor certificate itself is not part of the path: it is not checked against the validity period, and the
    // path validates only because its subject chains to the child's issuer.
    let renamed = Builder::new("Other", "Child", 8).build();
    let e = run(&[&renamed], &anchor, T2027, &AcceptAll).unwrap_err();
    assert_eq!(e.reason, Reason::IssuerMismatch);
}

#[test]
fn anchor_certificate_constraints_are_not_applied_by_default() {
    // Constraints on the anchor certificate (here a path length of zero, a keyUsage without keyCertSign and a
    // critical name constraint) are free to ignore (RFC 5280 6.2 paragraph 3): the default applies none of them.
    let anchor_der = Builder::new("X", "Anchor CA", 7)
        .with(ext(
            common::ID_BASIC_CONSTRAINTS,
            true,
            &common::basic_constraints(true, Some(0)),
        ))
        .with(ext(common::ID_KEY_USAGE, true, &key_usage(&[0])))
        .with(ext(common::ID_NAME_CONSTRAINTS, true, &common::seq(&[])))
        .build();
    let ca = Builder::new("Anchor CA", "Mid", 8).ca(None).build();
    let leaf = Builder::new("Mid", "Leaf", 9).build();
    let anchor = anchor_of(&anchor_der);
    let inputs = Inputs::new(T2027);
    assert!(
        validate(
            &[&ca, &leaf],
            &anchor,
            &inputs,
            &AcceptAll,
            &AssumeNotRevoked
        )
        .is_ok()
    );
    let _: TrustAnchor<'_> = anchor;
}

/// RFC 5280 6.2 paragraph 3: constraints in an anchor certificate are free to ignore. The default ignores them; the
/// opt-in maps them into the initial inputs (RFC 5937 3.2), so the result equals the same inputs written by hand.
/// The mappings one by one are in `tests/anchor_constraints.rs`.
#[test]
fn anchor_certificate_extensions_are_inputs_only_when_mapped() {
    let nc = |permitted: &str| {
        let subtree = seq(&[&common::tlv(0x82, permitted.as_bytes())]);
        ext(&[2, 5, 29, 30], true, &seq(&[&common::tlv(0xa0, &subtree)]))
    };
    let san = |name: &str| {
        ext(
            &[2, 5, 29, 17],
            false,
            &seq(&[&common::tlv(0x82, name.as_bytes())]),
        )
    };
    let root = Builder::new("Root", "Root", 1)
        .ca(None)
        .with(nc("example.com"))
        .build();
    let int = Builder::new("Root", "Int", 2).ca(None).build();
    let leaf = Builder::new("Int", "Leaf", 3)
        .with(san("www.example.net"))
        .build();
    let anchor = anchor_of(&root);
    let go = |inputs: &Inputs<'_>| {
        validate(
            &[&int, &leaf],
            &anchor,
            inputs,
            &AcceptAll,
            &AssumeNotRevoked,
        )
        .map(|_| ())
        .map_err(|e| (e.step, e.index, e.reason))
    };
    // Default: the anchor's name constraints are not applied.
    assert_eq!(go(&Inputs::new(T2027)), Ok(()));
    // Opt in: they are, as the initial permitted subtrees.
    let mut on = Inputs::new(T2027);
    on.anchor_constraints = certpath::AnchorConstraints::Enforce;
    let refused = Err((Step::NameConstraints, 1, Reason::NameNotPermitted));
    assert_eq!(go(&on), refused);
    // The same inputs by hand, with the anchor ignored, give the same answer: nothing is hidden state.
    let permitted = [x509kit::GeneralName::DnsName("example.com")];
    let mut by_hand = Inputs::new(T2027);
    by_hand.names.initial_permitted_subtrees = &permitted;
    assert_eq!(go(&by_hand), refused);
}
