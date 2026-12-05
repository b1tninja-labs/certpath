//! LDAP URIs for CRLs and `caIssuers` (RFC 4516 URLs, RFC 4511 protocol, RFC 4523 schema): not built. This file holds the
//! stub of the open row of `ROADMAP.md` M11 and `docs/notes/fetch.md` ("LDAP and FTP") holds the plan. Until it is built
//! an `ldap` URI is refused with its own typed reason (`CrlError::Ldap`, `IssuerError::Ldap`), tested in
//! `issuers::ldap_and_ftp_are_refused_by_name_and_nothing_is_sent` and `crl_fetch::statuses_schemes_and_sizes_are_refused`.

#[test]
#[ignore = "not implemented: an LDAP v3 anonymous simple search client (RFC 4511 bind and searchRequest, RFC 4516 URL, BER by berkit) behind a cargo feature `ldap`, for ldap:// CRL and caIssuers URIs; plan in docs/notes/fetch.md"]
fn an_ldap_url_is_searched_anonymously_and_the_der_values_of_its_attributes_are_read() {
    unreachable!("the stub of the open row");
}
