use crate::catch::Hit;
use crate::checks::Check;
use crate::verdict::{CheckResult, Verdict};

pub fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for item in value.chars() {
        match item {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn json_string(value: &str) -> String {
    format!("\"{}\"", json_escape(value))
}

pub fn render_registry_text(checks: &[Box<dyn Check>]) -> String {
    let mut out = String::from("ID                 CVE            DESCRIPTION\n");
    for check in checks {
        let cve = if check.cve().is_empty() {
            "-"
        } else {
            check.cve()
        };
        out.push_str(&format!(
            "{:<18} {:<14} {}\n",
            check.id(),
            cve,
            check.description()
        ));
    }
    out.push_str(&format!("\n{} checks registered\n", checks.len()));
    out
}

pub fn render_registry_json(checks: &[Box<dyn Check>]) -> String {
    let items: Vec<String> = checks
        .iter()
        .map(|check| {
            format!(
                "{{\"id\": {}, \"cve\": {}, \"title\": {}, \"description\": {}}}",
                json_string(check.id()),
                json_string(check.cve()),
                json_string(check.title()),
                json_string(check.description())
            )
        })
        .collect();
    format!("[{}]\n", items.join(", "))
}

pub fn render_text(target: &str, results: &[CheckResult], quiet: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!("target: {target}\n"));
    out.push_str(&format!(
        "{:<18} {:<14} {:<10} {}\n",
        "CHECK", "CVE", "VERDICT", "REASON"
    ));
    for result in results {
        let cve = if result.cve.is_empty() {
            "-"
        } else {
            result.cve.as_str()
        };
        out.push_str(&format!(
            "{:<18} {:<14} {:<10} {}\n",
            result.id, cve, result.verdict, result.reason
        ));
    }
    if !quiet {
        for result in results {
            if result.evidence.is_empty() {
                continue;
            }
            out.push_str(&format!("\n[{}]\n", result.id));
            for (index, evidence) in result.evidence.iter().enumerate() {
                out.push_str(&format!(
                    "  evidence {} request: {}\n",
                    index + 1,
                    evidence.request
                ));
                out.push_str(&format!(
                    "  evidence {} response: {}\n",
                    index + 1,
                    evidence.response
                ));
            }
        }
    }
    out.push_str(&format!("\n{}\n", summary_line(results)));
    out
}

pub fn summary_line(results: &[CheckResult]) -> String {
    let vulnerable = results
        .iter()
        .filter(|r| r.verdict == Verdict::Vulnerable)
        .count();
    let patched = results
        .iter()
        .filter(|r| r.verdict == Verdict::Patched)
        .count();
    let unknown = results
        .iter()
        .filter(|r| r.verdict == Verdict::Unknown)
        .count();
    format!("summary: {vulnerable} vulnerable, {patched} patched, {unknown} unknown")
}

fn result_json(result: &CheckResult) -> String {
    let evidence: Vec<String> = result
        .evidence
        .iter()
        .map(|item| {
            format!(
                "{{\"request\": {}, \"response\": {}}}",
                json_string(&item.request),
                json_string(&item.response)
            )
        })
        .collect();
    format!(
        "{{\"id\": {}, \"cve\": {}, \"title\": {}, \"verdict\": {}, \"reason\": {}, \"evidence\": [{}]}}",
        json_string(&result.id),
        json_string(&result.cve),
        json_string(&result.title),
        json_string(result.verdict.label()),
        json_string(&result.reason),
        evidence.join(", ")
    )
}

pub fn render_json(target: &str, results: &[CheckResult]) -> String {
    let items: Vec<String> = results.iter().map(result_json).collect();
    format!(
        "{{\"target\": {}, \"results\": [{}]}}\n",
        json_string(target),
        items.join(", ")
    )
}

pub fn render_hits_text(port: u16, hits: &[Hit]) -> String {
    let mut out = String::new();
    out.push_str(&format!("catch socket listening on port {port}\n"));
    if hits.is_empty() {
        out.push_str("no callbacks observed\n");
    }
    for (index, hit) in hits.iter().enumerate() {
        out.push_str(&format!(
            "hit {} at {} from {} line: {}\n",
            index + 1,
            hit.at,
            hit.source,
            hit.line
        ));
    }
    out.push_str(&format!("summary: {} hits\n", hits.len()));
    out
}

pub fn render_hits_json(port: u16, hits: &[Hit]) -> String {
    let items: Vec<String> = hits
        .iter()
        .map(|hit| {
            format!(
                "{{\"at\": {}, \"source\": {}, \"line\": {}}}",
                hit.at,
                json_string(&hit.source),
                json_string(&hit.line)
            )
        })
        .collect();
    format!("{{\"port\": {}, \"hits\": [{}]}}\n", port, items.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catch::Hit;
    use crate::checks::registry;
    use crate::verdict::{CheckResult, Evidence};

    #[test]
    fn json_escape_handles_specials() {
        assert_eq!(json_escape("plain"), "plain");
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(json_escape("line\nbreak\r\t"), "line\\nbreak\\r\\t");
        assert_eq!(json_escape("\u{1}"), "\\u0001");
    }

    #[test]
    fn render_json_encodes_results_and_evidence() {
        let result = CheckResult::new(
            "cve-2021-41773",
            "CVE-2021-41773",
            "Apache path traversal",
            Verdict::Vulnerable,
            "marker \"root:x:0:\" matched".to_string(),
        )
        .with_evidence(vec![Evidence::new(
            "GET /a HTTP/1.1".to_string(),
            "HTTP/1.1 200 OK\r\nroot:x:0:".to_string(),
        )]);
        let text = render_json("http://127.0.0.1:80", &[result]);
        assert!(text.starts_with("{\"target\": \"http://127.0.0.1:80\""));
        assert!(text.contains("\"verdict\": \"vulnerable\""));
        assert!(text.contains("\"reason\": \"marker \\\"root:x:0:\\\" matched\""));
        assert!(text.contains("\"request\": \"GET /a HTTP/1.1\""));
    }

    #[test]
    fn render_text_shows_table_and_summary() {
        let result = CheckResult::new(
            "banner",
            "-",
            "Banner",
            Verdict::Patched,
            "no match".to_string(),
        );
        let text = render_text("http://127.0.0.1:80", &[result], false);
        assert!(text.contains("target: http://127.0.0.1:80"));
        assert!(text.contains("CHECK"));
        assert!(text.contains("banner"));
        assert!(text.contains("summary: 0 vulnerable, 1 patched, 0 unknown"));
    }

    #[test]
    fn render_text_quiet_drops_evidence_blocks() {
        let result = CheckResult::new(
            "banner",
            "-",
            "Banner",
            Verdict::Vulnerable,
            "match".to_string(),
        )
        .with_evidence(vec![Evidence::new(
            "GET / HTTP/1.1".to_string(),
            "HTTP/1.1 200".to_string(),
        )]);
        let verbose = render_text("http://127.0.0.1:80", std::slice::from_ref(&result), false);
        let quiet = render_text("http://127.0.0.1:80", &[result], true);
        assert!(verbose.contains("evidence 1 request"));
        assert!(!quiet.contains("evidence 1 request"));
        assert!(quiet.contains("summary: 1 vulnerable"));
    }

    #[test]
    fn render_registry_lists_every_check() {
        let checks = registry();
        let text = render_registry_text(&checks);
        for id in crate::checks::registry_ids() {
            assert!(text.contains(id));
        }
        let json = render_registry_json(&checks);
        assert!(json.starts_with('['));
        assert!(json.ends_with("]\n"));
        assert!(json.contains("\"id\": \"banner\""));
    }

    #[test]
    fn render_hits_reports_source_and_line() {
        let hits = vec![Hit {
            at: 1700000000,
            source: "127.0.0.1:53311".to_string(),
            line: "0 ldap".to_string(),
        }];
        let text = render_hits_text(1389, &hits);
        assert!(text.contains("port 1389"));
        assert!(text.contains("127.0.0.1:53311"));
        assert!(text.contains("0 ldap"));
        assert!(text.contains("summary: 1 hits"));
        let json = render_hits_json(1389, &hits);
        assert!(json.contains("\"port\": 1389"));
        assert!(json.contains("\"source\": \"127.0.0.1:53311\""));
        assert!(json.contains("\"at\": 1700000000"));
    }
}
