mod common;

use common::{run_one, MockReply, MockRoute, MockServer};

use breacher::verdict::Verdict;

#[test]
fn envfile_reports_vulnerable_on_credential_marker() {
    let server = MockServer::start(&[MockRoute {
        path: "/.env",
        reply: MockReply::text(200, "OK", "APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n"),
    }]);
    let result = run_one("envfile", &server.url());
    assert_eq!(result.verdict, Verdict::Vulnerable);
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.response.contains("DB_PASSWORD=")));
}

#[test]
fn envfile_sends_exact_dot_env_path() {
    let server = MockServer::start(&[]);
    let _ = run_one("envfile", &server.url());
    assert!(server
        .request_lines()
        .iter()
        .any(|line| line.starts_with("GET /.env HTTP/1.1")));
}

#[test]
fn envfile_reports_patched_on_404() {
    let server = MockServer::start(&[]);
    let result = run_one("envfile", &server.url());
    assert_eq!(result.verdict, Verdict::Patched);
}

#[test]
fn envfile_reports_unknown_on_erroring_server() {
    let server = MockServer::erroring();
    let result = run_one("envfile", &server.url());
    assert_eq!(result.verdict, Verdict::Unknown);
}

#[test]
fn gitconfig_reports_vulnerable_on_repository_markers() {
    let server = MockServer::start(&[MockRoute {
        path: "/.git/config",
        reply: MockReply::text(
            200,
            "OK",
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@example.test:site.git\n",
        ),
    }]);
    let result = run_one("gitconfig", &server.url());
    assert_eq!(result.verdict, Verdict::Vulnerable);
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.response.contains("[core]")));
}

#[test]
fn gitconfig_reports_patched_on_clean_response() {
    let server = MockServer::start(&[MockRoute {
        path: "/.git/config",
        reply: MockReply::text(200, "OK", "welcome\n"),
    }]);
    let result = run_one("gitconfig", &server.url());
    assert_eq!(result.verdict, Verdict::Patched);
}

#[test]
fn gitconfig_reports_unknown_on_500() {
    let server = MockServer::start(&[MockRoute {
        path: "/.git/config",
        reply: MockReply::text(500, "Internal Server Error", "boom\n"),
    }]);
    let result = run_one("gitconfig", &server.url());
    assert_eq!(result.verdict, Verdict::Unknown);
}

#[test]
fn actuator_reports_vulnerable_on_env_and_heapdump() {
    let server = MockServer::start(&[
        MockRoute {
            path: "/actuator/env",
            reply: MockReply::json(200, "{\"propertySources\":[]}\n"),
        },
        MockRoute {
            path: "/actuator/heapdump",
            reply: MockReply::octets(200, "JAVA-PROFILE-1.0.2\n"),
        },
    ]);
    let result = run_one("actuator", &server.url());
    assert_eq!(result.verdict, Verdict::Vulnerable);
    assert!(result.reason.contains("/actuator/env"));
    assert!(result.reason.contains("/actuator/heapdump"));
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.response.contains("application/json")));
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.response.contains("application/octet-stream")));
}

#[test]
fn actuator_sends_both_probe_paths() {
    let server = MockServer::start(&[]);
    let _ = run_one("actuator", &server.url());
    let lines = server.request_lines();
    assert!(lines
        .iter()
        .any(|line| line.starts_with("GET /actuator/env HTTP/1.1")));
    assert!(lines
        .iter()
        .any(|line| line.starts_with("GET /actuator/heapdump HTTP/1.1")));
}

#[test]
fn actuator_reports_patched_when_endpoints_missing() {
    let server = MockServer::start(&[]);
    let result = run_one("actuator", &server.url());
    assert_eq!(result.verdict, Verdict::Patched);
    assert!(result.reason.contains("expected content type"));
}

#[test]
fn actuator_reports_unknown_on_500() {
    let server = MockServer::start(&[MockRoute {
        path: "/actuator/env",
        reply: MockReply::text(500, "Internal Server Error", "boom\n"),
    }]);
    let result = run_one("actuator", &server.url());
    assert_eq!(result.verdict, Verdict::Unknown);
}
