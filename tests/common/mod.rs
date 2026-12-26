#![allow(dead_code)]

pub mod json;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use breacher::checks::{registry, run_selected, RunOptions};
use breacher::http::parse_target;
use breacher::verdict::CheckResult;

#[derive(Clone)]
pub struct MockReply {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl MockReply {
    pub fn text(status: u16, reason: &'static str, body: &str) -> MockReply {
        MockReply {
            status,
            reason,
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: body.to_string(),
        }
    }

    pub fn json(status: u16, body: &str) -> MockReply {
        MockReply {
            status,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: body.to_string(),
        }
    }

    pub fn octets(status: u16, body: &str) -> MockReply {
        MockReply {
            status,
            reason: "OK",
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body: body.to_string(),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> MockReply {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

#[derive(Clone)]
pub struct MockRoute {
    pub path: &'static str,
    pub reply: MockReply,
}

pub struct MockServer {
    pub addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    closed: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl MockServer {
    pub fn start(routes: &[MockRoute]) -> MockServer {
        Self::build(routes.to_vec(), None, false, Vec::new())
    }

    pub fn with_callback(
        routes: &[MockRoute],
        callback_port: u16,
        callback_line: &str,
    ) -> MockServer {
        let addr = SocketAddr::from(([127, 0, 0, 1], callback_port));
        Self::build(
            routes.to_vec(),
            Some((addr, callback_line.to_string())),
            false,
            Vec::new(),
        )
    }

    pub fn erroring() -> MockServer {
        Self::build(Vec::new(), None, true, Vec::new())
    }

    pub fn start_sequence(replies: &[MockReply]) -> MockServer {
        Self::build(Vec::new(), None, false, replies.to_vec())
    }

    fn build(
        routes: Vec<MockRoute>,
        callback: Option<(SocketAddr, String)>,
        drop_connections: bool,
        sequence: Vec<MockReply>,
    ) -> MockServer {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let worker_requests = Arc::clone(&requests);
        let worker_closed = Arc::clone(&closed);
        let worker = thread::spawn(move || {
            let mut sequence_index = 0usize;
            while !worker_closed.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if drop_connections {
                            drop(stream);
                        } else if sequence_index < sequence.len() {
                            let reply = sequence[sequence_index].clone();
                            sequence_index += 1;
                            handle_sequence_connection(stream, &reply, &worker_requests);
                        } else if !sequence.is_empty() {
                            let reply = MockReply::text(404, "Not Found", "not found\n");
                            handle_sequence_connection(stream, &reply, &worker_requests);
                        } else {
                            handle_connection(stream, &routes, &callback, &worker_requests);
                        }
                    }
                    Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        MockServer {
            addr,
            requests,
            closed,
            worker: Some(worker),
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn raw_requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn request_lines(&self) -> Vec<String> {
        self.raw_requests()
            .iter()
            .map(|raw| raw.lines().next().unwrap_or_default().to_string())
            .collect()
    }

    pub fn saw_line_containing(&self, needle: &str) -> bool {
        self.raw_requests().iter().any(|raw| raw.contains(needle))
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = TcpStream::connect(("127.0.0.1", self.addr.port()));
            let _ = worker.join();
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    routes: &[MockRoute],
    callback: &Option<(SocketAddr, String)>,
    requests: &Mutex<Vec<String>>,
) {
    let raw = read_request(&mut stream);
    let path = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    requests
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(raw);
    if let Some((addr, line)) = callback {
        if let Ok(mut stream) = TcpStream::connect(addr) {
            let _ = stream.write_all(line.as_bytes());
            let _ = stream.write_all(b"\r\n");
        }
    }
    let reply = routes
        .iter()
        .find(|route| route.path == path)
        .map(|route| &route.reply);
    match reply {
        Some(reply) => write_response(&mut stream, reply),
        None => write_response(
            &mut stream,
            &MockReply::text(404, "Not Found", "not found\n"),
        ),
    }
}

fn handle_sequence_connection(
    mut stream: TcpStream,
    reply: &MockReply,
    requests: &Mutex<Vec<String>>,
) {
    let raw = read_request(&mut stream);
    requests
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(raw);
    write_response(&mut stream, reply);
}

fn read_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if buffer.len() > 8192 || find_terminator(&buffer) {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

fn find_terminator(buffer: &[u8]) -> bool {
    buffer.windows(4).any(|window| window == b"\r\n\r\n")
}

fn write_response(stream: &mut TcpStream, reply: &MockReply) {
    let mut out = format!("HTTP/1.1 {} {}\r\n", reply.status, reply.reason);
    for (name, value) in &reply.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        reply.body.len()
    ));
    out.push_str(&reply.body);
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.flush();
}

pub fn run_one(id: &str, url: &str) -> CheckResult {
    let target = parse_target(url).unwrap();
    let options = RunOptions::default();
    let found = registry()
        .into_iter()
        .find(|check| check.id() == id)
        .unwrap_or_else(|| panic!("check {id} missing from registry"));
    run_selected(&target, &[found], &options).remove(0)
}
