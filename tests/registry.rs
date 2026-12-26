mod common;

use common::MockServer;
use std::time::Duration;

use breacher::catch::Catcher;
use breacher::checks::{registry, resolve, run_selected, RunOptions};
use breacher::http::parse_target;
use breacher::verdict::Verdict;

#[test]
fn registry_ids_are_unique_and_described() {
    let checks = registry();
    assert_eq!(checks.len(), 10);
    let expected = [
        "cve-2021-41773",
        "cve-2021-42013",
        "cve-2020-3452",
        "cve-2019-11510",
        "cve-2021-44228",
        "actuator",
        "envfile",
        "gitconfig",
        "cve-2017-7529",
        "banner",
    ];
    let ids: Vec<&str> = checks.iter().map(|check| check.id()).collect();
    assert_eq!(ids, expected);
    let mut seen = Vec::new();
    for check in &checks {
        assert!(!seen.contains(&check.id()), "duplicate id {}", check.id());
        seen.push(check.id());
        assert!(!check.title().is_empty());
        assert!(!check.description().is_empty());
    }
}

#[test]
fn every_check_is_runnable_against_a_plain_404_target() {
    let server = MockServer::start(&[]);
    let target = parse_target(&server.url()).unwrap();
    let options = RunOptions::default();
    let results = run_selected(&target, &registry(), &options);
    assert_eq!(results.len(), registry().len());
    for result in &results {
        if result.id == "cve-2021-44228" {
            assert_eq!(result.verdict, Verdict::Unknown);
            assert!(result.reason.contains("needs-oob"));
        } else if result.id == "banner" {
            assert_eq!(result.verdict, Verdict::Unknown);
            assert!(result.reason.contains("no-regex"));
        } else {
            assert_eq!(
                result.verdict,
                Verdict::Patched,
                "check {} should treat a 404 as patched",
                result.id
            );
        }
    }
}

#[test]
fn resolve_rejects_unknown_check_ids() {
    let error = match resolve("cve-2021-9999") {
        Err(error) => error,
        Ok(_) => panic!("expected unknown check id error"),
    };
    assert!(error.contains("unknown check id"));
}

#[test]
fn run_selected_skips_https_targets_with_no_tls() {
    let target = parse_target("https://127.0.0.1:9").unwrap();
    let options = RunOptions::default();
    let results = run_selected(&target, &resolve("all").unwrap(), &options);
    for result in &results {
        assert_eq!(result.verdict, Verdict::Unknown);
        assert!(result.reason.contains("no-tls"));
    }
}

#[test]
fn run_selected_reports_unavailable_collaborator_socket() {
    let server = MockServer::start(&[]);
    let target = parse_target(&server.url()).unwrap();
    let reserved = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let guard = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let options = RunOptions {
        collaborator: Some("127.0.0.1".to_string()),
        listen_port: port,
        ..RunOptions::default()
    };
    let results = run_selected(&target, &resolve("all").unwrap(), &options);
    drop(guard);
    for result in &results {
        assert_eq!(result.verdict, Verdict::Unknown);
        assert!(result.reason.contains("collaborator"));
    }
}

#[test]
fn run_selected_starts_a_catch_session_for_the_collaborator() {
    let catcher_probe = Catcher::bind("127.0.0.1", 0).unwrap();
    let catch_port = catcher_probe.port();
    drop(catcher_probe);
    let target = parse_target("http://127.0.0.1:9").unwrap();
    let options = RunOptions {
        collaborator: Some("127.0.0.1".to_string()),
        listen_port: catch_port,
        timeout: Duration::from_secs(2),
        ..RunOptions::default()
    };
    let results = run_selected(&target, &resolve("all").unwrap(), &options);
    assert!(!results.is_empty());
}
