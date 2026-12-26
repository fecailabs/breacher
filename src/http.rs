use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn base_url(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }
}

pub fn parse_target(url: &str) -> Result<Target, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid target url, expected http://host:port, got {url}"))?;
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "unsupported scheme {scheme}, expected http or https"
        ));
    }
    let hostport = rest.split('/').next().unwrap_or("");
    if hostport.is_empty() {
        return Err("target host is empty".to_string());
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("invalid port in target: {hostport}"))?;
            (host.to_string(), port)
        }
        None => (hostport.to_string(), default_port(scheme)),
    };
    if host.is_empty() {
        return Err("target host is empty".to_string());
    }
    Ok(Target {
        scheme: scheme.to_string(),
        host,
        port,
    })
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" {
        443
    } else {
        80
    }
}

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

impl Request {
    pub fn get(path: &str) -> Request {
        Request {
            method: "GET".to_string(),
            path: path.to_string(),
            headers: Vec::new(),
            body: None,
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Request {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn request_line(&self) -> String {
        format!("{} {} HTTP/1.1", self.method, self.path)
    }

    pub fn excerpt(&self) -> String {
        let mut out = self.request_line();
        for (name, value) in &self.headers {
            out.push_str("\r\n");
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
        }
        out
    }

    pub fn to_wire(&self, host: &str) -> String {
        let mut out = format!("{} {} HTTP/1.1\r\n", self.method, self.path);
        let mut has_host = false;
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        if !has_host {
            out.push_str(&format!("Host: {host}\r\n"));
        }
        out.push_str("Connection: close\r\n");
        match &self.body {
            Some(body) => {
                out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
                out.push_str(body);
            }
            None => out.push_str("\r\n"),
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn status_line(&self) -> String {
        format!("HTTP/1.1 {} {}", self.status, self.reason)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        header_value(&self.headers, name)
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn excerpt(&self) -> String {
        let mut out = self.status_line();
        for name in ["server", "x-powered-by", "content-type"] {
            if let Some(value) = self.header(name) {
                out.push_str("\r\n");
                out.push_str(name);
                out.push_str(": ");
                out.push_str(value);
            }
        }
        let head: String = self.body_text().chars().take(200).collect();
        if !head.is_empty() {
            out.push_str("\r\n\r\n");
            out.push_str(&head);
        }
        out
    }
}

pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_is(headers: &[(String, String)], name: &str, value: &str) -> bool {
    header_value(headers, name).is_some_and(|found| found.eq_ignore_ascii_case(value))
}

#[derive(Clone, Debug)]
pub enum HttpError {
    Io(String),
    Bad(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::Io(message) => write!(f, "io error: {message}"),
            HttpError::Bad(message) => write!(f, "bad response: {message}"),
        }
    }
}

pub fn send(target: &Target, request: &Request, timeout: Duration) -> Result<Response, HttpError> {
    let addr = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|err| HttpError::Io(err.to_string()))?
        .next()
        .ok_or_else(|| HttpError::Io(format!("no address resolved for {}", target.host)))?;
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|err| HttpError::Io(err.to_string()))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| HttpError::Io(err.to_string()))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| HttpError::Io(err.to_string()))?;
    let wire = request.to_wire(&target.host);
    stream
        .write_all(wire.as_bytes())
        .map_err(|err| HttpError::Io(err.to_string()))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|err| HttpError::Io(err.to_string()))?;
    parse_response(&raw)
}

pub fn parse_response(raw: &[u8]) -> Result<Response, HttpError> {
    let split = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| HttpError::Bad("no header terminator found".to_string()))?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body_bytes = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| HttpError::Bad("empty response head".to_string()))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(HttpError::Bad(format!(
            "not an http response: {status_line}"
        )));
    }
    let status = parts
        .next()
        .unwrap_or_default()
        .parse::<u16>()
        .map_err(|_| HttpError::Bad(format!("bad status in line: {status_line}")))?;
    let reason = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let body = if header_is(&headers, "transfer-encoding", "chunked") {
        decode_chunked(body_bytes)?
    } else if let Some(length) =
        header_value(&headers, "content-length").and_then(|value| value.parse::<usize>().ok())
    {
        let end = length.min(body_bytes.len());
        body_bytes[..end].to_vec()
    } else {
        body_bytes.to_vec()
    };
    Ok(Response {
        status,
        reason,
        headers,
        body,
    })
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    let mut cursor = 0usize;
    loop {
        let offset = find_subslice(&raw[cursor..], b"\r\n")
            .ok_or_else(|| HttpError::Bad("truncated chunk header".to_string()))?
            + cursor;
        let size_line = String::from_utf8_lossy(&raw[cursor..offset]).into_owned();
        let size_text = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| HttpError::Bad(format!("bad chunk size: {size_text}")))?;
        cursor = offset + 2;
        if size == 0 {
            break;
        }
        let end = cursor.saturating_add(size).min(raw.len());
        body.extend_from_slice(&raw[cursor..end]);
        cursor = end.saturating_add(2);
        if cursor >= raw.len() {
            break;
        }
    }
    Ok(body)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
