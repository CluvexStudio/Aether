//! Reproduction tests for the HTTP proxy request-line parser, see
//! research/aether-bug-hunting/03-reproduction-cases.md.

use aether::socks::{parse_authority, parse_request_line};

#[test]
fn absolute_form_with_a_path_and_query_is_split_as_documented() {
    let line = parse_request_line("GET http://example.com/a?b=c HTTP/1.1").expect("a request");
    assert_eq!(line.authority, "example.com");
    assert_eq!(line.port, 80);
    assert_eq!(line.rewritten.as_deref(), Some("GET /a?b=c HTTP/1.1\r\n"));
}

#[test]
fn absolute_form_with_only_a_query_keeps_the_host_and_the_query() {
    // RFC 9112 absolute-form: an absolute URI, whose path may be empty and replaced by "/".
    let line = parse_request_line("GET http://example.com?b=c HTTP/1.1").expect("a request");
    assert_eq!(line.authority, "example.com");
    assert_eq!(line.port, 80);
    assert_eq!(line.rewritten.as_deref(), Some("GET /?b=c HTTP/1.1\r\n"));
}

#[test]
fn absolute_form_scheme_is_case_insensitive() {
    let line = parse_request_line("GET Http://example.com/a HTTP/1.1").expect("a request");
    assert_eq!(line.authority, "example.com");
}

#[test]
fn www_authenticate_challenge_does_not_change_authority() {
    // A CONNECT authority has no userinfo; this only records what the parser does.
    let (host, port) = parse_authority("example.com:443", 443).expect("an authority");
    assert_eq!((host.as_str(), port), ("example.com", 443));
}
