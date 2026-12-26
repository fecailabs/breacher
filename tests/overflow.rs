mod common;

use common::{run_one, MockReply, MockServer};

use breacher::verdict::Verdict;

static OVERFLOW_HEADER: &str = "Range: bytes=-9223372036854775807";

#[test]
fn range_overflow_reports_vulnerable_on_leaking_206() {
    let server = MockServer::start_sequence(&[
        MockReply::text(200, "OK", &"A".repeat(16)),
        MockReply::text(
            206,
            "Partial Content",
            &format!("{}{}", "A".repeat(16), "LEAKED-BYTES"),
        ),
    ]);
    let result = run_one("cve-2017-7529", &server.url());
    assert_eq!(result.verdict, Verdict::Vulnerable);
    assert!(result.reason.contains("extra bytes"));
    assert!(result
        .evidence
        .iter()
        .any(|evidence| evidence.response.contains("206")));
}

#[test]
fn range_overflow_sends_oversized_negative_range() {
    let server = MockServer::start_sequence(&[
        MockReply::text(200, "OK", "baseline"),
        MockReply::text(416, "Range Not Satisfiable", "err"),
    ]);
    let _ = run_one("cve-2017-7529", &server.url());
    let raw = server.raw_requests();
    assert!(
        raw.iter().any(|request| request.contains(OVERFLOW_HEADER)),
        "expected oversized Range header, got {raw:?}"
    );
    assert_eq!(raw.len(), 2);
}

#[test]
fn range_overflow_reports_patched_on_416() {
    let server = MockServer::start_sequence(&[
        MockReply::text(200, "OK", "baseline"),
        MockReply::text(416, "Range Not Satisfiable", "err"),
    ]);
    let result = run_one("cve-2017-7529", &server.url());
    assert_eq!(result.verdict, Verdict::Patched);
    assert!(result.reason.contains("no overflow leak"));
}

#[test]
fn range_overflow_reports_patched_when_206_has_no_extra_bytes() {
    let server = MockServer::start_sequence(&[
        MockReply::text(200, "OK", "same-size"),
        MockReply::text(206, "Partial Content", "same-size"),
    ]);
    let result = run_one("cve-2017-7529", &server.url());
    assert_eq!(result.verdict, Verdict::Patched);
}

#[test]
fn range_overflow_reports_unknown_on_erroring_server() {
    let server = MockServer::erroring();
    let result = run_one("cve-2017-7529", &server.url());
    assert_eq!(result.verdict, Verdict::Unknown);
    assert!(result.reason.contains("baseline probe failed"));
}
