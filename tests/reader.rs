//! The certificate view and extension lookup over x509kit.
mod common;
#[path = "support/polcerts.rs"]
mod polcerts;

use certpath::{CertView, LookupError};
use common::{
    Builder, ID_BASIC_CONSTRAINTS, basic_constraints, ext, fixture, integer, key_usage, oid, seq,
    tlv,
};
use polcerts::{
    ID_CERT_POLICIES, ID_INHIBIT_ANY, ID_POLICY_CONSTRAINTS, ID_POLICY_MAPPINGS, arcs_of,
    cpol_infos, cps, pinfo, pmap, unotice,
};
use x509kit::extvals::KeyUsageBit;
use x509kit::{Decoded, GeneralName, Policy, Version, oids};

fn within(outer: &[u8], inner: &[u8]) -> bool {
    let o = outer.as_ptr_range();
    let i = inner.as_ptr_range();
    o.start <= i.start && i.end <= o.end
}

#[test]
fn certificate_view_borrows_the_input() {
    let der = fixture("leaf");
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    // Everything handed on is a slice of the caller's buffer: nothing is copied or re-encoded.
    assert!(std::ptr::eq(v.der().as_ptr(), der.as_ptr()));
    assert!(within(&der, v.tbs_der()));
    assert!(within(&der, v.signature().unwrap()));
    assert!(within(&der, v.spki().encoding));
    // The tbsCertificate is the complete encoded TBS: its header and contents, ending where the algorithm begins.
    assert_eq!(v.tbs_der()[0], 0x30);
    assert_eq!(&der[4..4 + v.tbs_der().len()], v.tbs_der());
    assert_eq!(v.version(), Version::V3);
    assert!(x509kit::oids::is(
        &v.signature_algorithm().oid,
        oids::ECDSA_WITH_SHA256
    ));
    assert!(v.validity().not_before.unix < v.validity().not_after.unix);
    assert_eq!(v.issuer().rdns().count(), 1);
    assert_eq!(v.subject().rdns().count(), 1);
    assert!(x509kit::oids::is(
        &v.spki().algorithm.oid,
        oids::ID_EC_PUBLIC_KEY
    ));
    // A truncated input is an error, not a view.
    assert!(CertView::read(&der[..der.len() - 1], &Policy::STRICT).is_err());
}

#[test]
fn extension_lookup_reports_unparsed_extensions() {
    // A parsed list: present with its critical flag, absent as None, a missing critical read as FALSE.
    let der = Builder::new("A", "B", 1)
        .with(ext(
            ID_BASIC_CONSTRAINTS,
            false,
            &basic_constraints(true, None),
        ))
        .with(ext(common::ID_KEY_USAGE, true, &key_usage(&[0])))
        .build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    let bc = v.extension(oids::BASIC_CONSTRAINTS).unwrap().unwrap();
    assert!(!bc.critical);
    assert!(v.extension(oids::KEY_USAGE).unwrap().unwrap().critical);
    assert_eq!(v.extension(oids::SUBJECT_ALT_NAME), Ok(None));
    // An extension x509kit cannot parse (an encoded DEFAULT FALSE critical) makes "absent" unprovable: the lookup
    // for an OID the list does not parse is an error, never None.
    let encoded_false = common::seq(&[
        &common::oid(oids::SUBJECT_ALT_NAME),
        &common::tlv(0x01, &[0x00]),
        &common::octets(&common::seq(&[&common::tlv(0x82, b"a.example")])),
    ]);
    let der = Builder::new("A", "B", 1).with(encoded_false).build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    assert!(v.has_unparsed_extension());
    assert_eq!(
        v.extension(oids::SUBJECT_ALT_NAME),
        Err(LookupError::Unparsed)
    );
    assert_eq!(v.extension(oids::KEY_USAGE), Err(LookupError::Unparsed));
    // A certificate with no extension at all is not "unparsed".
    let der = Builder::new("A", "B", 1).build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    assert_eq!(v.extension(oids::KEY_USAGE), Ok(None));
}

#[test]
fn basic_constraints_decoded() {
    let ca = fixture("int-ca0");
    let v = CertView::read(&ca, &Policy::STRICT).unwrap();
    let (critical, d) = v.decoded(oids::BASIC_CONSTRAINTS).unwrap().unwrap();
    assert!(critical);
    let Decoded::BasicConstraints(bc) = d else {
        panic!("not basic constraints");
    };
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(0));
    let leaf = fixture("leaf");
    let v = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let Some((_, Decoded::BasicConstraints(bc))) = v.decoded(oids::BASIC_CONSTRAINTS).unwrap()
    else {
        panic!("leaf has basic constraints");
    };
    assert!(!bc.ca);
    assert_eq!(bc.path_len_constraint, None);
    // A value that does not decode is reported as such (an encoded cA DEFAULT FALSE is a DER error).
    let bad = common::seq(&[&common::tlv(0x01, &[0x00])]);
    let der = Builder::new("A", "B", 1)
        .with(ext(ID_BASIC_CONSTRAINTS, true, &bad))
        .build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    assert_eq!(
        v.decoded(oids::BASIC_CONSTRAINTS).unwrap_err(),
        LookupError::Undecodable
    );
}

#[test]
fn key_usage_decoded() {
    let ca = fixture("int-ca0");
    let v = CertView::read(&ca, &Policy::STRICT).unwrap();
    let Some((true, Decoded::KeyUsage(ku))) = v.decoded(oids::KEY_USAGE).unwrap() else {
        panic!("int-ca0 has a critical key usage");
    };
    assert!(ku.has(KeyUsageBit::KeyCertSign));
    assert!(!ku.has(KeyUsageBit::CrlSign));
    assert!(!ku.has(KeyUsageBit::DigitalSignature));
    let leaf = fixture("leaf");
    let v = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let Some((_, Decoded::KeyUsage(ku))) = v.decoded(oids::KEY_USAGE).unwrap() else {
        panic!("leaf has key usage");
    };
    assert!(ku.has(KeyUsageBit::DigitalSignature));
    assert!(!ku.has(KeyUsageBit::KeyCertSign));
    // The bit string omits trailing zero bits: keyCertSign (bit 5) alone is a 6-bit string, and bit 8 reads unset.
    let der = Builder::new("A", "B", 1)
        .with(ext(common::ID_KEY_USAGE, false, &key_usage(&[5])))
        .build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    let Some((_, Decoded::KeyUsage(ku))) = v.decoded(oids::KEY_USAGE).unwrap() else {
        panic!();
    };
    assert!(ku.has(KeyUsageBit::KeyCertSign));
    assert!(!ku.has(KeyUsageBit::DecipherOnly));
}

#[test]
fn general_names_decoded() {
    let leaf = fixture("leaf");
    let v = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let Some((_, Decoded::SubjectAltName(names))) = v.decoded(oids::SUBJECT_ALT_NAME).unwrap()
    else {
        panic!("leaf has a subjectAltName");
    };
    let all: Vec<_> = names.iter().collect();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0], GeneralName::DnsName("leaf.example.com"));
}

#[test]
fn name_constraints_decoded() {
    let ca = fixture("int-nc");
    let v = CertView::read(&ca, &Policy::STRICT).unwrap();
    let Some((true, Decoded::NameConstraints(nc))) = v.decoded(oids::NAME_CONSTRAINTS).unwrap()
    else {
        panic!("int-nc has critical name constraints");
    };
    assert!(nc.excluded.is_none());
    let permitted = nc.permitted.expect("permitted subtrees");
    let subtrees: Vec<_> = permitted.iter().collect();
    assert_eq!(subtrees.len(), 1);
    assert_eq!(subtrees[0].base, GeneralName::DnsName("example.com"));
    assert_eq!(subtrees[0].minimum, 0);
    assert_eq!(subtrees[0].maximum, None);
}

#[test]
fn extended_key_usage_decoded() {
    let leaf = fixture("leaf");
    let v = CertView::read(&leaf, &Policy::STRICT).unwrap();
    let Some((_, Decoded::ExtendedKeyUsage(eku))) = v.decoded(oids::EXT_KEY_USAGE).unwrap() else {
        panic!("leaf has extKeyUsage");
    };
    let all: Vec<_> = eku.iter().collect();
    assert_eq!(all.len(), 1);
    assert!(oids::is(&all[0], oids::KP_SERVER_AUTH));
}

#[test]
fn certificate_policies_decoded() {
    // RFC 5280 4.2.1.4: policies in order, qualifiers raw, anyPolicy recognised.
    let infos = [
        pinfo("p1", &[cps("http://x"), unotice("n")]),
        pinfo("any", &[]),
    ];
    let der = Builder::new("A", "B", 1)
        .with(cpol_infos(&infos, true))
        .build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    let Some((critical, Decoded::CertificatePolicies(cp))) =
        v.decoded(oids::CERTIFICATE_POLICIES).unwrap()
    else {
        panic!("certificatePolicies decodes");
    };
    assert!(critical);
    let all: Vec<_> = cp.iter().collect();
    assert_eq!(all.len(), 2);
    assert!(oids::is(&all[0].policy_identifier, &arcs_of("p1")));
    assert!(!oids::is(&all[0].policy_identifier, oids::ANY_POLICY));
    assert!(oids::is(&all[1].policy_identifier, oids::ANY_POLICY));
    let q: Vec<_> = all[0].qualifiers().collect();
    assert_eq!(q.len(), 2);
    assert!(oids::is(&q[0].id, oids::QT_CPS));
    assert_eq!(q[0].qualifier, tlv(0x16, b"http://x"));
    assert!(oids::is(&q[1].id, oids::QT_UNOTICE));
    assert_eq!(all[1].qualifiers().count(), 0);
    // An empty list, an empty qualifier list and trailing octets are refused.
    for bad in [
        seq(&[]),
        seq(&[&seq(&[&oid(&arcs_of("p1")), &seq(&[])])]),
        seq(&[&seq(&[&oid(&arcs_of("p1"))]), &[0x05, 0x00]]),
    ] {
        let der = Builder::new("A", "B", 1)
            .with(ext(ID_CERT_POLICIES, false, &bad))
            .build();
        let v = CertView::read(&der, &Policy::STRICT).unwrap();
        assert_eq!(
            v.decoded(oids::CERTIFICATE_POLICIES).unwrap_err(),
            LookupError::Undecodable
        );
    }
}

#[test]
fn policy_mappings_decoded() {
    // RFC 5280 4.2.1.5: pairs in order, at least one; anyPolicy is the policy step's to refuse, not the decoder's.
    let der = Builder::new("A", "B", 1)
        .with(pmap(&[("p1", "p2"), ("p1", "p3"), ("p4", "any")]))
        .build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    let Some((critical, Decoded::PolicyMappings(pm))) = v.decoded(oids::POLICY_MAPPINGS).unwrap()
    else {
        panic!("policyMappings decodes");
    };
    assert!(critical);
    let all: Vec<_> = pm.iter().collect();
    assert_eq!(all.len(), 3);
    assert!(oids::is(&all[0].issuer_domain_policy, &arcs_of("p1")));
    assert!(oids::is(&all[1].subject_domain_policy, &arcs_of("p3")));
    assert!(oids::is(&all[2].subject_domain_policy, oids::ANY_POLICY));
    for bad in [
        seq(&[]),
        seq(&[&seq(&[&oid(&arcs_of("p1"))])]),
        seq(&[&seq(&[
            &oid(&arcs_of("p1")),
            &oid(&arcs_of("p2")),
            &oid(&arcs_of("p3")),
        ])]),
    ] {
        let der = Builder::new("A", "B", 1)
            .with(ext(ID_POLICY_MAPPINGS, true, &bad))
            .build();
        let v = CertView::read(&der, &Policy::STRICT).unwrap();
        assert_eq!(
            v.decoded(oids::POLICY_MAPPINGS).unwrap_err(),
            LookupError::Undecodable
        );
    }
}

fn policy_constraints_of(
    value: &[u8],
) -> Result<x509kit::extvals_more::PolicyConstraints, LookupError> {
    let der = Builder::new("A", "B", 1)
        .with(ext(ID_POLICY_CONSTRAINTS, true, value))
        .build();
    let v = CertView::read(&der, &Policy::STRICT).unwrap();
    match v.decoded(oids::POLICY_CONSTRAINTS)? {
        Some((_, Decoded::PolicyConstraints(pc))) => Ok(pc),
        _ => panic!("policyConstraints present"),
    }
}

#[test]
fn policy_constraints_decoded() {
    // RFC 4.2.1.11: requireExplicitPolicy [0] and inhibitPolicyMapping [1], each optional, SkipCerts non-negative.
    let both = policy_constraints_of(&seq(&[&tlv(0x80, &[3]), &tlv(0x81, &[7])])).unwrap();
    assert_eq!(
        (both.require_explicit_policy, both.inhibit_policy_mapping),
        (Some(3), Some(7))
    );
    let first = policy_constraints_of(&seq(&[&tlv(0x80, &[0])])).unwrap();
    assert_eq!(
        (first.require_explicit_policy, first.inhibit_policy_mapping),
        (Some(0), None)
    );
    let second = policy_constraints_of(&seq(&[&tlv(0x81, &[0])])).unwrap();
    assert_eq!(
        (
            second.require_explicit_policy,
            second.inhibit_policy_mapping
        ),
        (None, Some(0))
    );
    // Beyond one octet: 256 needs two.
    let wide = policy_constraints_of(&seq(&[&tlv(0x80, &[1, 0])])).unwrap();
    assert_eq!(wide.require_explicit_policy, Some(256));
    // An empty sequence (4.2.1.11 paragraph 5), a negative value, the wrong order and a wrong tag are refused.
    for bad in [
        seq(&[]),
        seq(&[&tlv(0x80, &[0xff])]),
        seq(&[&tlv(0x81, &[1]), &tlv(0x80, &[1])]),
        seq(&[&tlv(0x82, &[1])]),
    ] {
        assert_eq!(
            policy_constraints_of(&bad).unwrap_err(),
            LookupError::Undecodable
        );
    }
}

#[test]
fn inhibit_any_policy_decoded() {
    // RFC 4.2.1.14: one SkipCerts.
    let decode = |value: &[u8]| {
        let der = Builder::new("A", "B", 1)
            .with(ext(ID_INHIBIT_ANY, true, value))
            .build();
        let v = CertView::read(&der, &Policy::STRICT).unwrap();
        match v.decoded(oids::INHIBIT_ANY_POLICY) {
            Ok(Some((true, Decoded::InhibitAnyPolicy(ia)))) => Ok(ia.skip_certs),
            Ok(_) => panic!("inhibitAnyPolicy present and critical"),
            Err(e) => Err(e),
        }
    };
    assert_eq!(decode(&integer(5)), Ok(5));
    assert_eq!(decode(&integer(0)), Ok(0));
    assert_eq!(decode(&tlv(0x02, &[1, 0])), Ok(256));
    for bad in [tlv(0x02, &[0xff]), seq(&[&integer(1)])] {
        assert_eq!(decode(&bad), Err(LookupError::Undecodable), "{bad:?}");
    }
    // Two integers do not even form one extension value: x509kit leaves the extension unparsed, which fails closed.
    assert_eq!(
        decode(&[integer(1), integer(2)].concat()),
        Err(LookupError::Unparsed)
    );
}
