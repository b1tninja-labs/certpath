//! The opt-in purpose check on the target.
mod common;

use certpath::{AssumeNotRevoked, Inputs, Purpose, Reason, Step, validate};
use common::{
    AcceptAll, Builder, ID_EXT_KEY_USAGE, T2027, anchor_of, ext, fixture, oid, seq, table_for,
};
use x509kit::extvals::KeyUsageBit;
use x509kit::oids;

fn check(purpose: Purpose<'_>, leaf_name: &str) -> Result<(), certpath::Error> {
    let (root, int, leaf) = (fixture("root"), fixture("int-ca"), fixture(leaf_name));
    let anchor = anchor_of(&root);
    let mut inputs = Inputs::new(T2027);
    inputs.purpose = purpose;
    let path: [&[u8]; 2] = [&int, &leaf];
    validate(
        &path,
        &anchor,
        &inputs,
        &table_for(&root, &path),
        &AssumeNotRevoked,
    )
    .map(|_| ())
}

#[test]
fn purpose_check_is_opt_in_and_both_extensions_apply() {
    // No purpose named: no check, whatever the extensions say.
    assert!(check(Purpose::default(), "leaf-client").is_ok());
    let server = Purpose {
        extended_key_usage: Some(oids::KP_SERVER_AUTH),
        ..Purpose::default()
    };
    let client = Purpose {
        extended_key_usage: Some(oids::KP_CLIENT_AUTH),
        ..Purpose::default()
    };
    assert!(check(server, "leaf").is_ok());
    let e = check(client, "leaf").unwrap_err();
    assert_eq!(
        (e.step, e.index, e.reason),
        (Step::Purpose, 1, Reason::PurposeNotPermitted)
    );
    assert!(check(client, "leaf-client").is_ok());
    assert_eq!(
        check(server, "leaf-client").unwrap_err().reason,
        Reason::PurposeNotPermitted
    );
    // keyUsage applies independently of extKeyUsage: serverAuth is named but the key usage bit is not set.
    let both = Purpose {
        key_usage: Some(KeyUsageBit::KeyCertSign),
        extended_key_usage: Some(oids::KP_SERVER_AUTH),
        allow_any_extended_key_usage: false,
    };
    assert_eq!(
        check(both, "leaf").unwrap_err().reason,
        Reason::PurposeNotPermitted
    );
    let ds = Purpose {
        key_usage: Some(KeyUsageBit::DigitalSignature),
        ..both
    };
    assert!(check(ds, "leaf").is_ok());
    // An extension that is absent places no restriction (the builder leaf has neither).
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let bare = Builder::new("Anchor", "Leaf", 2).build();
    let mut inputs = Inputs::new(T2027);
    inputs.purpose = both;
    assert!(validate(&[&bare], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
    // anyExtendedKeyUsage names every purpose only when the caller allows it.
    let any = Builder::new("Anchor", "Leaf", 2)
        .with(ext(
            ID_EXT_KEY_USAGE,
            false,
            &seq(&[&oid(oids::ANY_EXTENDED_KEY_USAGE)]),
        ))
        .build();
    inputs.purpose = server;
    let e = validate(&[&any], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).unwrap_err();
    assert_eq!(e.reason, Reason::PurposeNotPermitted);
    inputs.purpose.allow_any_extended_key_usage = true;
    assert!(validate(&[&any], &anchor, &inputs, &AcceptAll, &AssumeNotRevoked).is_ok());
}

#[test]
fn intermediate_eku_does_not_restrict_by_default() {
    // An intermediate whose extKeyUsage lists only clientAuth does not limit the serverAuth leaf below it: no
    // chain rule is built, and the opt-in purpose check looks at the target alone.
    let anchor_der = Builder::new("R", "Anchor", 1).build();
    let anchor = anchor_of(&anchor_der);
    let mid = Builder::new("Anchor", "Mid", 2)
        .ca(None)
        .with(ext(
            ID_EXT_KEY_USAGE,
            false,
            &seq(&[&oid(oids::KP_CLIENT_AUTH)]),
        ))
        .build();
    let leaf = Builder::new("Mid", "Leaf", 3)
        .with(ext(
            ID_EXT_KEY_USAGE,
            false,
            &seq(&[&oid(oids::KP_SERVER_AUTH)]),
        ))
        .build();
    assert!(
        certpath::validate(
            &[&mid, &leaf],
            &anchor,
            &Inputs::new(T2027),
            &AcceptAll,
            &AssumeNotRevoked
        )
        .is_ok()
    );
    let mut inputs = Inputs::new(T2027);
    inputs.purpose.extended_key_usage = Some(oids::KP_SERVER_AUTH);
    assert!(
        validate(
            &[&mid, &leaf],
            &anchor,
            &inputs,
            &AcceptAll,
            &AssumeNotRevoked
        )
        .is_ok()
    );
}
