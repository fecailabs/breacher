mod common;

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

use common::json::{self, Json};
use common::{MockReply, MockRoute, MockServer};

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let output: Output = Command::new(env!("CARGO_BIN_EXE_breacher"))
        .args(args)
        .output()
        .expect("spawn breacher binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn parse_json(text: &str) -> Json {
    json::parse(text).expect("cli json output should decode")
}

fn passwd_line() -> String {
    "root:x:0:0:root:/root:/bin/sh\n".to_string()
}

#[test]
fn list_prints_the_whole_registry() {
    let (code, stdout, stderr) = run_cli(&["list"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("cve-2021-41773"));
    assert!(stdout.contains("cve-2021-44228"));
    assert!(stdout.contains("banner"));
    assert!(stdout.contains("10 checks registered"));
}

#[test]
fn list_json_decodes_with_unique_ids() {
    let (code, stdout, stderr) = run_cli(&["list", "--json"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    let value = parse_json(&stdout);
    let items = value.as_arr().expect("registry json array");
    assert_eq!(items.len(), 10);
    let mut ids = Vec::new();
    for item in items {
        assert!(item.get("id").and_then(Json::as_str).is_some());
        assert!(item.get("title").and_then(Json::as_str).is_some());
        assert!(item.get("description").and_then(Json::as_str).is_some());
        ids.push(item.get("id").and_then(Json::as_str).unwrap().to_string());
    }
    let unique: std::collections::HashSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), 10);
}

#[test]
fn version_flag_prints_cargo_version() {
    let (code, stdout, _) = run_cli(&["-version"]);
    assert_eq!(code, 0);
    assert_eq!(stdout, "breacher 0.1.0\n");
}

#[test]
fn help_command_prints_usage() {
    let (code, stdout, _) = run_cli(&["help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("USAGE"));
    assert!(stdout.contains("EXIT CODES"));
}

#[test]
fn run_vulnerable_target_exits_zero() {
    let server = MockServer::start(&[MockRoute {
        path: "/cgi-bin/../../etc/passwd",
        reply: MockReply::text(200, "OK", &passwd_line()),
    }]);
    let (code, stdout, stderr) = run_cli(&["run", &server.url(), "--checks", "cve-2021-41773"]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("vulnerable"));
    assert!(stdout.contains("summary: 1 vulnerable"));
}

#[test]
fn run_clean_target_exits_one() {
    let server = MockServer::start(&[]);
    let (code, stdout, _) = run_cli(&["run", &server.url(), "--checks", "cve-2021-41773"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("patched"));
}

#[test]
fn run_json_output_decodes() {
    let server = MockServer::start(&[MockRoute {
        path: "/cgi-bin/../../etc/passwd",
        reply: MockReply::text(200, "OK", &passwd_line()),
    }]);
    let (code, stdout, _) =
        run_cli(&["run", &server.url(), "--checks", "cve-2021-41773", "--json"]);
    assert_eq!(code, 0);
    let value = parse_json(&stdout);
    assert!(value
        .get("target")
        .and_then(Json::as_str)
        .unwrap()
        .starts_with("http://127.0.0.1:"));
    let results = value.get("results").and_then(Json::as_arr).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].get("verdict").and_then(Json::as_str),
        Some("vulnerable")
    );
    assert_eq!(
        results[0].get("cve").and_then(Json::as_str),
        Some("CVE-2021-41773")
    );
    let evidence = results[0].get("evidence").and_then(Json::as_arr).unwrap();
    assert!(evidence[0]
        .get("request")
        .and_then(Json::as_str)
        .unwrap()
        .contains("GET /cgi-bin/../../etc/passwd"));
    assert!(evidence[0]
        .get("response")
        .and_then(Json::as_str)
        .unwrap()
        .contains("root:x:0:"));
}

#[test]
fn run_unknown_check_id_fails_with_error() {
    let server = MockServer::start(&[]);
    let (code, stdout, stderr) = run_cli(&["run", &server.url(), "--checks", "cve-2021-9999"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("unknown check id"));
    assert!(stderr.contains("cve-2021-9999"));
    assert!(stdout.is_empty());
}

#[test]
fn run_https_target_skips_every_check_with_no_tls() {
    let (code, stdout, _) = run_cli(&[
        "run",
        "https://127.0.0.1:9",
        "--checks",
        "cve-2021-41773,banner",
    ]);
    assert_eq!(code, 1);
    assert!(stdout.contains("no-tls"));
    assert!(stdout.contains("summary: 0 vulnerable, 0 patched, 2 unknown"));
}

#[test]
fn run_accepts_insecure_flag_as_no_op() {
    let server = MockServer::start(&[]);
    let (code, _, stderr) = run_cli(&["run", &server.url(), "-k", "--checks", "banner"]);
    assert_eq!(code, 1, "-k must be accepted, stderr: {stderr}");
}

#[test]
fn run_writes_output_file_with_o_flag() {
    let server = MockServer::start(&[MockRoute {
        path: "/cgi-bin/../../etc/passwd",
        reply: MockReply::text(200, "OK", &passwd_line()),
    }]);
    let path = std::env::temp_dir().join("breacher-cli-out.json");
    let _ = std::fs::remove_file(&path);
    let path_text = path.to_str().unwrap().to_string();
    let (code, stdout, _) = run_cli(&[
        "run",
        &server.url(),
        "--checks",
        "cve-2021-41773",
        "--json",
        "-o",
        &path_text,
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("wrote"));
    let stored = std::fs::read_to_string(&path).expect("output file written");
    assert!(stored.contains("\"verdict\": \"vulnerable\""));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn run_quiet_drops_evidence_blocks() {
    let server = MockServer::start(&[MockRoute {
        path: "/cgi-bin/../../etc/passwd",
        reply: MockReply::text(200, "OK", &passwd_line()),
    }]);
    let (code, stdout, _) = run_cli(&["run", &server.url(), "--checks", "cve-2021-41773", "-q"]);
    assert_eq!(code, 0);
    assert!(!stdout.contains("evidence 1 request"));
    assert!(stdout.contains("vulnerable"));
}

#[test]
fn run_banner_mode_with_regex_flags_old_versions() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n").with_header("Server", "Apache/2.4.4 (Unix)"),
    }]);
    let (code, stdout, _) = run_cli(&[
        "run",
        &server.url(),
        "--checks",
        "banner",
        "--regex",
        "Apache/2\\.4\\.4",
    ]);
    assert_eq!(code, 0);
    assert!(stdout.contains("matches pattern"));
}

#[test]
fn run_collaborator_flags_run_probe_without_callback() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n"),
    }]);
    let (code, stdout, _) = run_cli(&[
        "run",
        &server.url(),
        "--checks",
        "cve-2021-44228",
        "--collaborator",
        "127.0.0.1",
        "--listen",
        "0",
    ]);
    assert_eq!(code, 1);
    assert!(stdout.contains("no callback observed"));
}

#[test]
fn run_without_target_url_errors() {
    let (code, _, stderr) = run_cli(&["run"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("exactly one target url"));
}

#[test]
fn catch_mode_logs_hit_with_source_port() {
    let reserved = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let mut child = Command::new(env!("CARGO_BIN_EXE_breacher"))
        .args([
            "catch",
            "--port",
            &port.to_string(),
            "--timeout",
            "8",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn breacher catch");
    let mut connected = false;
    for _ in 0..80 {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            stream.write_all(b"0 breacher ldap callback\r\n").unwrap();
            connected = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(connected, "catch socket never accepted a connection");
    let output = child.wait().expect("wait for catch process");
    assert_eq!(output.code(), Some(0));
    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        use std::io::Read;
        let _ = pipe.read_to_string(&mut stdout);
    }
    let value = parse_json(&stdout);
    assert_eq!(value.get("port").and_then(Json::as_num), Some(port as f64));
    let hits = value.get("hits").and_then(Json::as_arr).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].get("line").and_then(Json::as_str),
        Some("0 breacher ldap callback")
    );
    let source = hits[0].get("source").and_then(Json::as_str).unwrap();
    assert!(source.starts_with("127.0.0.1:"));
    let peer_port = source
        .split(':')
        .next_back()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    assert!(peer_port > 0);
}

#[test]
fn catch_mode_without_hits_exits_one() {
    let reserved = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let (code, stdout, _) = run_cli(&[
        "catch",
        "--port",
        &port.to_string(),
        "--timeout",
        "1",
        "--json",
    ]);
    assert_eq!(code, 1);
    let value = parse_json(&stdout);
    assert!(value.get("hits").and_then(Json::as_arr).unwrap().is_empty());
}

#[test]
fn catch_mode_refuses_occupied_port() {
    let guard = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = guard.local_addr().unwrap().port();
    let (code, _, stderr) = run_cli(&["catch", "--port", &port.to_string(), "--timeout", "1"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("cannot bind catch socket"));
}
