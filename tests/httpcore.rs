use std::time::Duration;

use breacher::http::{parse_response, parse_target, send, HttpError, Request};

#[test]
fn parse_target_defaults_port_and_keeps_scheme() {
    let target = parse_target("http://example.com").unwrap();
    assert_eq!(target.scheme, "http");
    assert_eq!(target.host, "example.com");
    assert_eq!(target.port, 80);
    assert_eq!(target.base_url(), "http://example.com:80");
}

#[test]
fn parse_target_reads_explicit_port() {
    let target = parse_target("http://127.0.0.1:8443/app").unwrap();
    assert_eq!(target.host, "127.0.0.1");
    assert_eq!(target.port, 8443);
}

#[test]
fn parse_target_accepts_https_scheme_for_no_tls_reporting() {
    let target = parse_target("https://example.com").unwrap();
    assert_eq!(target.scheme, "https");
    assert_eq!(target.port, 443);
}

#[test]
fn parse_target_rejects_bad_input() {
    assert!(parse_target("example.com").is_err());
    assert!(parse_target("ftp://example.com").is_err());
    assert!(parse_target("http://").is_err());
    assert!(parse_target("http://host:notaport").is_err());
}

#[test]
fn request_wire_has_host_and_connection_close() {
    let request = Request::get("/x").with_header("X-A", "1");
    let wire = request.to_wire("target.test");
    assert!(wire.starts_with("GET /x HTTP/1.1\r\n"));
    assert!(wire.contains("X-A: 1\r\n"));
    assert!(wire.contains("Host: target.test\r\n"));
    assert!(wire.contains("Connection: close\r\n"));
    assert!(wire.ends_with("\r\n\r\n"));
}

#[test]
fn request_excerpt_lists_request_line_and_headers() {
    let request = Request::get("/").with_header("User-Agent", "breacher");
    assert_eq!(request.excerpt(), "GET / HTTP/1.1\r\nUser-Agent: breacher");
}

#[test]
fn parse_response_cuts_body_on_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloTRAILING";
    let response = parse_response(raw).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.reason, "OK");
    assert_eq!(response.body_text(), "hello");
}

#[test]
fn parse_response_reads_body_until_close_without_length() {
    let raw = b"HTTP/1.1 404 Not Found\r\nServer: mock\r\n\r\ngone";
    let response = parse_response(raw).unwrap();
    assert_eq!(response.status, 404);
    assert_eq!(response.header("server"), Some("mock"));
    assert_eq!(response.body_text(), "gone");
}

#[test]
fn parse_response_decodes_chunked_bodies() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3;x=1\r\nabc\r\n0\r\n\r\n";
    let response = parse_response(raw).unwrap();
    assert_eq!(response.body_text(), "helloabc");
}

#[test]
fn parse_response_rejects_non_http_input() {
    assert!(parse_response(b"").is_err());
    assert!(parse_response(b"not http at all").is_err());
    assert!(parse_response(b"HTTP/1.1 abc Bad\r\n\r\n").is_err());
}

#[test]
fn response_excerpt_truncates_body() {
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{}",
        "x".repeat(500)
    );
    let response = parse_response(raw.as_bytes()).unwrap();
    let excerpt = response.excerpt();
    assert!(excerpt.contains("content-type: text/plain"));
    assert!(excerpt.len() < 300);
}

#[test]
fn send_reports_transport_error_for_closed_port() {
    let target = parse_target("http://127.0.0.1:1").unwrap();
    let error = send(&target, &Request::get("/"), Duration::from_secs(1)).unwrap_err();
    assert!(matches!(error, HttpError::Io(_)));
}
