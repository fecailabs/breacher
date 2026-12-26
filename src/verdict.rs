use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Vulnerable,
    Patched,
    Unknown,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Vulnerable => "vulnerable",
            Verdict::Patched => "patched",
            Verdict::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Clone, Debug)]
pub struct Evidence {
    pub request: String,
    pub response: String,
}

impl Evidence {
    pub fn new(request: String, response: String) -> Evidence {
        Evidence { request, response }
    }
}

#[derive(Clone, Debug)]
pub struct CheckResult {
    pub id: String,
    pub cve: String,
    pub title: String,
    pub verdict: Verdict,
    pub reason: String,
    pub evidence: Vec<Evidence>,
}

impl CheckResult {
    pub fn new(id: &str, cve: &str, title: &str, verdict: Verdict, reason: String) -> CheckResult {
        CheckResult {
            id: id.to_string(),
            cve: cve.to_string(),
            title: title.to_string(),
            verdict,
            reason,
            evidence: Vec::new(),
        }
    }

    pub fn with_evidence(mut self, evidence: Vec<Evidence>) -> CheckResult {
        self.evidence = evidence;
        self
    }

    pub fn is_vulnerable(&self) -> bool {
        self.verdict == Verdict::Vulnerable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_labels_are_lowercase() {
        assert_eq!(Verdict::Vulnerable.label(), "vulnerable");
        assert_eq!(Verdict::Patched.label(), "patched");
        assert_eq!(Verdict::Unknown.label(), "unknown");
    }

    #[test]
    fn verdict_display_matches_label() {
        assert_eq!(Verdict::Patched.to_string(), "patched");
        assert_eq!(Verdict::Unknown.to_string(), "unknown");
    }

    #[test]
    fn check_result_carries_evidence() {
        let result = CheckResult::new(
            "cve-2021-41773",
            "CVE-2021-41773",
            "Apache path traversal",
            Verdict::Vulnerable,
            "marker matched".to_string(),
        )
        .with_evidence(vec![Evidence::new(
            "GET / HTTP/1.1".to_string(),
            "HTTP/1.1 200 OK".to_string(),
        )]);
        assert!(result.is_vulnerable());
        assert_eq!(result.evidence.len(), 1);
        assert_eq!(result.evidence[0].request, "GET / HTTP/1.1");
        assert_eq!(result.evidence[0].response, "HTTP/1.1 200 OK");
    }

    #[test]
    fn clean_result_is_not_vulnerable() {
        let result = CheckResult::new(
            "banner",
            "-",
            "Banner match",
            Verdict::Patched,
            "no match".to_string(),
        );
        assert!(!result.is_vulnerable());
        assert!(result.evidence.is_empty());
    }
}
