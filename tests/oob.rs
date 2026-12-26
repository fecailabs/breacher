mod common;

use std::time::Duration;

use common::{run_one, MockReply, MockRoute, MockServer};

use breacher::catch::Catcher;
use breacher::checks::{registry, run_selected, RunContext, RunOptions};
use breacher::http::parse_target;
use breacher::verdict::Verdict;

#[test]
fn log4shell_sends_jndi_probe_headers_and_flags_needs_oob() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n"),
    }]);
    let result = run_one("cve-2021-44228", &server.url());
    assert_eq!(result.verdict, Verdict::Unknown);
    assert!(result.reason.contains("needs-oob"));
    assert!(result.reason.contains("collaborator"));
    assert!(server.saw_line_containing("X-Api-Version: ${jndi:ldap://"));
    assert!(server.saw_line_containing("User-Agent: ${jndi:ldap://"));
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.request.contains("${jndi:ldap://")));
}

#[test]
fn log4shell_confirms_vulnerable_through_catch_callback() {
    let catcher = Catcher::bind("127.0.0.1", 0).unwrap();
    let server = MockServer::with_callback(
        &[MockRoute {
            path: "/",
            reply: MockReply::text(200, "OK", "index\n"),
        }],
        catcher.port(),
        "0 breacher44228 ldap callback",
    );
    let target = parse_target(&server.url()).unwrap();
    let ctx = RunContext {
        target: &target,
        timeout: Duration::from_secs(5),
        regex: None,
        collaborator: Some("127.0.0.1"),
        catcher: Some(&catcher),
    };
    let found = registry()
        .into_iter()
        .find(|check| check.id() == "cve-2021-44228")
        .unwrap();
    let result = found.run(&ctx);
    assert_eq!(result.verdict, Verdict::Vulnerable);
    assert!(result.reason.contains("callback observed"));
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.response.contains("breacher44228")));
    assert!(catcher
        .hits()
        .iter()
        .any(|hit| hit.line.contains("breacher44228") && hit.source.contains("127.0.0.1:")));
}

#[test]
fn log4shell_reports_unknown_when_no_callback_arrives() {
    let catcher = Catcher::bind("127.0.0.1", 0).unwrap();
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n"),
    }]);
    let target = parse_target(&server.url()).unwrap();
    let ctx = RunContext {
        target: &target,
        timeout: Duration::from_secs(5),
        regex: None,
        collaborator: Some("127.0.0.1"),
        catcher: Some(&catcher),
    };
    let found = registry()
        .into_iter()
        .find(|check| check.id() == "cve-2021-44228")
        .unwrap();
    let result = found.run(&ctx);
    assert_eq!(result.verdict, Verdict::Unknown);
    assert!(result.reason.contains("no callback observed"));
}

#[test]
fn run_selected_starts_a_catch_session_and_reports_probe_results() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n"),
    }]);
    let target = parse_target(&server.url()).unwrap();
    let options = RunOptions {
        collaborator: Some("127.0.0.1".to_string()),
        listen_port: 0,
        timeout: Duration::from_secs(5),
        selection: "cve-2021-44228".to_string(),
        ..RunOptions::default()
    };
    let results = run_selected(&target, &resolve_one(), &options);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].id, "cve-2021-44228");
    assert_eq!(results[0].verdict, Verdict::Unknown);
    assert!(results[0].reason.contains("no callback observed"));
}

fn resolve_one() -> Vec<Box<dyn breacher::checks::Check>> {
    breacher::checks::resolve("cve-2021-44228").unwrap()
}
