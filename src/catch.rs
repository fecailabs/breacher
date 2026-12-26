use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct Hit {
    pub at: u64,
    pub source: String,
    pub line: String,
}

pub struct Catcher {
    port: u16,
    hits: Arc<Mutex<Vec<Hit>>>,
    closed: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Catcher {
    pub fn bind(host: &str, port: u16) -> std::io::Result<Catcher> {
        let listener = TcpListener::bind((host, port))?;
        let bound = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let hits = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let worker_hits = Arc::clone(&hits);
        let worker_closed = Arc::clone(&closed);
        let worker = thread::spawn(move || {
            while !worker_closed.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => record_connection(stream, peer.to_string(), &worker_hits),
                    Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Catcher {
            port: bound,
            hits,
            closed,
            worker: Some(worker),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn hits(&self) -> Vec<Hit> {
        self.hits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Catcher {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            let _ = worker.join();
        }
    }
}

fn record_connection(mut stream: TcpStream, source: String, hits: &Mutex<Vec<Hit>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if buffer.len() >= 1024 || buffer.contains(&b'\n') {
                    break;
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&buffer).into_owned();
    let line = text.lines().next().unwrap_or_default().to_string();
    let line = if line.is_empty() {
        "(no data before close)".to_string()
    } else {
        line
    };
    let mut guard = hits.lock().unwrap_or_else(PoisonError::into_inner);
    guard.push(Hit {
        at: epoch_seconds(),
        source,
        line,
    });
}

pub fn capture(host: &str, port: u16, window: Duration) -> std::io::Result<(u16, Vec<Hit>)> {
    let catcher = Catcher::bind(host, port)?;
    let bound = catcher.port();
    let deadline = Instant::now() + window;
    let mut hits = Vec::new();
    while Instant::now() < deadline {
        hits = catcher.hits();
        if !hits.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    drop(catcher);
    Ok((bound, hits))
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|delta| delta.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn catcher_records_line_and_source_port() {
        let catcher = Catcher::bind("127.0.0.1", 0).unwrap();
        assert!(catcher.port() > 0);
        let mut stream = TcpStream::connect(("127.0.0.1", catcher.port())).unwrap();
        stream.write_all(b"0 ldap callback probe\r\n").unwrap();
        stream.flush().unwrap();
        let mut observed = Vec::new();
        for _ in 0..50 {
            observed = catcher.hits();
            if !observed.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].line, "0 ldap callback probe");
        assert!(observed[0].source.starts_with("127.0.0.1:"));
        let peer_port = observed[0]
            .source
            .split(':')
            .next_back()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(0);
        assert!(peer_port > 0);
    }

    #[test]
    fn capture_stops_early_on_first_hit() {
        let port = free_port();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream.write_all(b"ping\r\n").unwrap();
        });
        let started = Instant::now();
        let (_, hits) = capture("127.0.0.1", port, Duration::from_secs(6)).unwrap();
        let elapsed = started.elapsed();
        writer.join().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, "ping");
        assert!(elapsed < Duration::from_secs(5));
    }

    #[test]
    fn capture_times_out_with_no_hits() {
        let port = free_port();
        let (_, hits) = capture("127.0.0.1", port, Duration::from_millis(300)).unwrap();
        assert!(hits.is_empty());
    }

    fn free_port() -> u16 {
        TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
}
