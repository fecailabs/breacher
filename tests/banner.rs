mod common;

use std::time::Duration;

use common::{run_one, MockReply, MockRoute, MockServer};

use breacher::checks::{registry, RunContext};
use breacher::http::parse_target;
use breacher::verdict::Verdict;

fn run_banner(url: &str, regex: Option<&str>) -> breacher::verdict::CheckResult {
    let target = parse_target(url).unwrap();
    let ctx = RunContext {
        target: &target,
        timeout: Duration::from_secs(5),
        regex,
        collaborator: None,
        catcher: None,
    };
    registry()
        .into_iter()
        .find(|check| check.id() == "banner")
        .unwrap()
        .run(&ctx)
}

#[test]
fn banner_reports_vulnerable_on_matching_version_pattern() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n").with_header("Server", "Apache/2.4.4 (Unix)"),
    }]);
    let result = run_banner(&server.url(), Some(r"Apache/2\.4\.4"));
    assert_eq!(result.verdict, Verdict::Vulnerable);
    assert!(result.reason.contains("matches pattern"));
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.response.contains("Apache/2.4.4")));
}

#[test]
fn banner_reports_patched_when_pattern_does_not_match() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n").with_header("Server", "nginx/1.25.3"),
    }]);
    let result = run_banner(&server.url(), Some(r"Apache/2\.4\.4"));
    assert_eq!(result.verdict, Verdict::Patched);
    assert!(result.reason.contains("does not match"));
}

#[test]
fn banner_flags_x_powered_by_when_server_missing() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n").with_header("X-Powered-By", "PHP/7.4.3"),
    }]);
    let result = run_banner(&server.url(), Some("PHP/.+"));
    assert_eq!(result.verdict, Verdict::Vulnerable);
}

#[test]
fn banner_without_regex_reports_unknown() {
    let server = MockServer::start(&[]);
    let result = run_banner(&server.url(), None);
    assert_eq!(result.verdict, Verdict::Unknown);
    assert!(result.reason.contains("no-regex"));
}

#[test]
fn banner_without_server_header_reports_unknown() {
    let server = MockServer::start(&[MockRoute {
        path: "/",
        reply: MockReply::text(200, "OK", "index\n"),
    }]);
    let result = run_banner(&server.url(), Some("Apache"));
    assert_eq!(result.verdict, Verdict::Unknown);
    assert!(result.reason.contains("without a Server"));
}

#[test]
fn banner_with_invalid_regex_reports_unknown() {
    let server = MockServer::start(&[]);
    let result = run_banner(&server.url(), Some("bad\\"));
    assert_eq!(result.verdict, Verdict::Unknown);
    assert!(result.reason.contains("invalid banner regex"));
}

#[test]
fn banner_check_from_cli_helper_defaults_to_unknown() {
    let server = MockServer::start(&[]);
    let result = run_one("banner", &server.url());
    assert_eq!(result.verdict, Verdict::Unknown);
}
