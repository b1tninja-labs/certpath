//! The "certs-only" CMS message reader (`certpath_fetch::cms`, RFC 5280 4.2.2.1 paragraph 13, RFC 5652 3, 5.1, 5.2 paragraph
//! 8, 10.2.2, 10.2.3): the OpenSSL-built messages of `tests/data/caissuers` (`gen.sh` there) agree with OpenSSL's own
//! reading of them, a hand-built BER message with indefinite lengths reads, and everything that is not the degenerate
//! `SignedData` is refused with its own reason, without a panic on any damage.
#![allow(clippy::too_many_lines)]
mod support;

#[path = "../../../tests/common/mod.rs"]
mod common;

use certpath_fetch::cms::{CmsError, MAX_CERTIFICATES, certificates_of};
use common::{cat, oid, seq, set, tlv};
use support::data;

const SIGNED_DATA: &[u64] = &[1, 2, 840, 113_549, 1, 7, 2];
const DATA: &[u64] = &[1, 2, 840, 113_549, 1, 7, 1];

fn chain(name: &str) -> Vec<u8> {
    data(&format!("chains/{name}.der"))
}

#[test]
fn openssls_certs_only_messages_read_as_openssl_reads_them() {
    let three = data("caissuers/root-int-leaf.p7c");
    let got = certificates_of(&three).unwrap();
    assert_eq!(
        got.certificates,
        vec![
            chain("root").as_slice(),
            chain("int-ca").as_slice(),
            chain("leaf").as_slice()
        ]
    );
    assert_eq!(got.skipped, 0);

    let one = data("caissuers/int.p7c");
    let got = certificates_of(&one).unwrap();
    assert_eq!(got.certificates, vec![chain("crl/int").as_slice()]);

    // The CRL in the crls [1] field is ignored.
    let with_crl = data("caissuers/root-int-with-crl.p7c");
    let got = certificates_of(&with_crl).unwrap();
    assert_eq!(
        got.certificates,
        vec![chain("crl/root").as_slice(), chain("crl/int").as_slice()]
    );
}

fn certs_set(certs: &[&[u8]]) -> Vec<u8> {
    tlv(0xa0, &cat(certs))
}

/// A `SignedData` with the given parts: version 1, no digest algorithms, `encap`, the optional fields, `signers`.
fn signed(encap: &[u8], optional: &[&[u8]], signers: &[u8]) -> Vec<u8> {
    let version = tlv(0x02, &[1]);
    let digests = set(&[]);
    let mut parts: Vec<&[u8]> = vec![&version, &digests, encap];
    parts.extend_from_slice(optional);
    parts.push(signers);
    seq(&parts)
}

fn content_info(content_type: &[u64], body: &[u8]) -> Vec<u8> {
    seq(&[&oid(content_type), &tlv(0xa0, body)])
}

fn degenerate_encap() -> Vec<u8> {
    seq(&[&oid(DATA)])
}

fn message(optional: &[&[u8]]) -> Vec<u8> {
    content_info(
        SIGNED_DATA,
        &signed(&degenerate_encap(), optional, &set(&[])),
    )
}

#[test]
fn a_ber_message_with_indefinite_lengths_reads() {
    let root = chain("root");
    let int = chain("int-ca");
    let eoc = [0u8, 0];
    // 30 80 OID A0 80 30 80 INTEGER SET encap A0 80 certs 00 00 SET 00 00 00 00 00 00
    let encap = cat(&[&[0x30, 0x80], &oid(DATA), &eoc]);
    let certs = cat(&[&[0xa0, 0x80], &root, &int, &eoc]);
    let signed_data = cat(&[
        &[0x30, 0x80],
        &tlv(0x02, &[1]),
        &set(&[]),
        &encap,
        &certs,
        &set(&[]),
        &eoc,
    ]);
    let ci = cat(&[
        &[0x30, 0x80],
        &oid(SIGNED_DATA),
        &[0xa0, 0x80],
        &signed_data,
        &eoc,
        &eoc,
    ]);
    let got = certificates_of(&ci).unwrap();
    assert_eq!(got.certificates, vec![root.as_slice(), int.as_slice()]);
}

#[test]
fn the_members_that_are_not_x509_certificates_are_skipped_and_counted() {
    let root = chain("root");
    // [2] IMPLICIT AttributeCertificateV2 (a constructed context tag), [3] other.
    let attr = tlv(0xa2, &seq(&[&tlv(0x02, &[1])]));
    let other = tlv(0xa3, &cat(&[&oid(&[1, 2, 3]), &tlv(0x04, b"x")]));
    let m = message(&[&certs_set(&[&attr, &root, &other])]);
    let got = certificates_of(&m).unwrap();
    assert_eq!(got.certificates, vec![root.as_slice()]);
    assert_eq!(got.skipped, 2);
    // Only skipped members: no certificate.
    let m = message(&[&certs_set(&[&attr])]);
    assert_eq!(certificates_of(&m), Err(CmsError::NoCertificates));
    // A member that is neither: refused.
    let m = message(&[&certs_set(&[&tlv(0x04, b"x")])]);
    assert_eq!(certificates_of(&m), Err(CmsError::Malformed));
}

#[test]
fn what_is_not_the_degenerate_signed_data_is_refused_with_its_reason() {
    let root = chain("root");
    let certs = certs_set(&[&root]);
    // Another content type.
    let m = content_info(DATA, &tlv(0x04, b"hello"));
    assert_eq!(certificates_of(&m), Err(CmsError::NotSignedData));
    // No certificates field, or an empty one.
    assert_eq!(
        certificates_of(&message(&[])),
        Err(CmsError::NoCertificates)
    );
    assert_eq!(
        certificates_of(&message(&[&certs_set(&[])])),
        Err(CmsError::NoCertificates)
    );
    // A signer (any SignerInfo-looking element): not certs-only.
    let m = content_info(
        SIGNED_DATA,
        &signed(
            &degenerate_encap(),
            &[&certs],
            &set(&[&seq(&[&tlv(0x02, &[1])])]),
        ),
    );
    assert_eq!(certificates_of(&m), Err(CmsError::NotCertsOnly));
    // Content in the encapsulated content info.
    let with_content = seq(&[&oid(DATA), &tlv(0xa0, &tlv(0x04, b"x"))]);
    let m = content_info(SIGNED_DATA, &signed(&with_content, &[&certs], &set(&[])));
    assert_eq!(certificates_of(&m), Err(CmsError::NotCertsOnly));
    // A content type other than id-data.
    let other = seq(&[&oid(&[1, 2, 840, 113_549, 1, 9, 16, 1, 4])]);
    let m = content_info(SIGNED_DATA, &signed(&other, &[&certs], &set(&[])));
    assert_eq!(certificates_of(&m), Err(CmsError::NotCertsOnly));
    // The signerInfos must be a SET: a primitive in its place is no SignedData.
    let prim = seq(&[
        &tlv(0x02, &[1]),
        &set(&[]),
        &degenerate_encap(),
        &certs,
        &tlv(0x04, b""),
    ]);
    assert_eq!(
        certificates_of(&content_info(SIGNED_DATA, &prim)),
        Err(CmsError::Malformed)
    );
    // The crls field alone is fine; two certificates fields are not.
    let crls = tlv(0xa1, b"");
    assert!(certificates_of(&message(&[&certs, &crls])).is_ok());
    assert_eq!(
        certificates_of(&message(&[&certs, &certs])),
        Err(CmsError::Malformed)
    );
    // Structure errors.
    assert_eq!(certificates_of(b""), Err(CmsError::Malformed));
    assert_eq!(certificates_of(&root), Err(CmsError::Malformed));
    let mut trailing = message(&[&certs]);
    trailing.push(0);
    assert_eq!(certificates_of(&trailing), Err(CmsError::Malformed));
    // The explicit [0] must hold exactly one SignedData; the version must be an INTEGER.
    let m = seq(&[&oid(SIGNED_DATA), &tlv(0xa0, b"")]);
    assert_eq!(certificates_of(&m), Err(CmsError::Malformed));
    let bad_version = seq(&[
        &tlv(0x04, &[1]),
        &set(&[]),
        &degenerate_encap(),
        &certs,
        &set(&[]),
    ]);
    let m = content_info(SIGNED_DATA, &bad_version);
    assert_eq!(certificates_of(&m), Err(CmsError::Malformed));
}

#[test]
fn the_number_of_certificates_is_capped() {
    let root = chain("root");
    let many: Vec<&[u8]> = (0..MAX_CERTIFICATES).map(|_| root.as_slice()).collect();
    let m = message(&[&certs_set(&many)]);
    assert_eq!(
        certificates_of(&m).unwrap().certificates.len(),
        MAX_CERTIFICATES
    );
    let one_more: Vec<&[u8]> = (0..=MAX_CERTIFICATES).map(|_| root.as_slice()).collect();
    let m = message(&[&certs_set(&one_more)]);
    assert_eq!(certificates_of(&m), Err(CmsError::TooMany));
}

#[test]
fn damage_is_an_error_and_never_a_panic() {
    let good = data("caissuers/root-int-leaf.p7c");
    for n in 0..good.len() {
        let _ = certificates_of(&good[..n]);
    }
    for i in 0..good.len() {
        for x in [0x01u8, 0x80, 0xff] {
            let mut bad = good.clone();
            bad[i] ^= x;
            let _ = certificates_of(&bad);
        }
    }
    // Deep nesting is bounded by the reader's depth limit.
    let mut deep = tlv(0x30, b"");
    for _ in 0..200 {
        deep = tlv(0x30, &deep);
    }
    assert_eq!(certificates_of(&deep), Err(CmsError::Malformed));
}
