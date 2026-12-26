pub mod actuator;
pub mod apachedouble;
pub mod apachetraversal;
pub mod banner;
pub mod ciscotraversal;
pub mod envfile;
pub mod gitconfig;
pub mod log4shell;
pub mod pulsetraversal;
pub mod rangeoverflow;

use std::time::Duration;

use crate::catch::Catcher;
use crate::http::{self, Request, Response, Target};
use crate::verdict::{CheckResult, Evidence, Verdict};

pub trait Check {
    fn id(&self) -> &'static str;
    fn cve(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn run(&self, ctx: &RunContext) -> CheckResult;
}

pub struct Meta {
    pub id: &'static str,
    pub cve: &'static str,
    pub title: &'static str,
    pub description: &'static str,
}

pub struct RunContext<'a> {
    pub target: &'a Target,
    pub timeout: Duration,
    pub regex: Option<&'a str>,
    pub collaborator: Option<&'a str>,
    pub catcher: Option<&'a Catcher>,
}

pub struct RunOptions {
    pub timeout: Duration,
    pub selection: String,
    pub collaborator: Option<String>,
    pub listen_port: u16,
    pub regex: Option<String>,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions {
            timeout: Duration::from_secs(10),
            selection: "all".to_string(),
            collaborator: None,
            listen_port: 1389,
            regex: None,
        }
    }
}

pub fn registry() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(apachetraversal::ApacheTraversal),
        Box::new(apachedouble::ApacheDouble),
        Box::new(ciscotraversal::CiscoTraversal),
        Box::new(pulsetraversal::PulseTraversal),
        Box::new(log4shell::Log4Shell),
        Box::new(actuator::Actuator),
        Box::new(envfile::EnvFile),
        Box::new(gitconfig::GitConfig),
        Box::new(rangeoverflow::RangeOverflow),
        Box::new(banner::Banner),
    ]
}

pub fn registry_ids() -> Vec<&'static str> {
    registry().iter().map(|check| check.id()).collect()
}

pub fn resolve(selection: &str) -> Result<Vec<Box<dyn Check>>, String> {
    if selection.trim().eq_ignore_ascii_case("all") {
        return Ok(registry());
    }
    let mut wanted: Vec<&str> = Vec::new();
    for token in selection.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if !registry_ids().contains(&token) {
            return Err(format!(
                "unknown check id: {token} (run breacher list for the registry)"
            ));
        }
        if !wanted.contains(&token) {
            wanted.push(token);
        }
    }
    if wanted.is_empty() {
        return Err("empty check selection, use all or a comma separated id list".to_string());
    }
    Ok(registry()
        .into_iter()
        .filter(|check| wanted.contains(&check.id()))
        .collect())
}

pub fn run_selected(
    target: &Target,
    checks: &[Box<dyn Check>],
    options: &RunOptions,
) -> Vec<CheckResult> {
    if target.scheme == "https" {
        return checks
            .iter()
            .map(|check| {
                CheckResult::new(
                    check.id(),
                    check.cve(),
                    check.title(),
                    Verdict::Unknown,
                    "https target skipped: plain http client only (no-tls)".to_string(),
                )
            })
            .collect();
    }
    let mut session: Option<Catcher> = None;
    if let Some(host) = &options.collaborator {
        session = match Catcher::bind(host, options.listen_port) {
            Ok(catcher) => Some(catcher),
            Err(err) => {
                return checks
                    .iter()
                    .map(|check| {
                        CheckResult::new(
                            check.id(),
                            check.cve(),
                            check.title(),
                            Verdict::Unknown,
                            format!("collaborator catch socket unavailable: {err}"),
                        )
                    })
                    .collect();
            }
        };
    }
    let ctx = RunContext {
        target,
        timeout: options.timeout,
        regex: options.regex.as_deref(),
        collaborator: options.collaborator.as_deref(),
        catcher: session.as_ref(),
    };
    let results: Vec<CheckResult> = checks.iter().map(|check| check.run(&ctx)).collect();
    drop(session);
    results
}

pub fn fetch(ctx: &RunContext, request: &Request) -> Result<Response, String> {
    http::send(ctx.target, request, ctx.timeout).map_err(|err| err.to_string())
}

pub fn probe_shell(ctx: &RunContext, meta: &Meta, paths: &[&str]) -> Option<CheckResult> {
    for path in paths {
        let mut request = Request::get(path);
        request.method = "POST".to_string();
        request.headers = vec![("Content-Type".to_string(), "text/plain".to_string())];
        request.body = Some("echo; id".to_string());
        if let Ok(response) = fetch(ctx, &request) {
            let text = String::from_utf8_lossy(&response.body);
            if response.status == 200 && text.contains("uid=") {
                let evidence = vec![record(&request, &response)];
                return Some(
                    CheckResult::new(
                        meta.id,
                        meta.cve,
                        meta.title,
                        Verdict::Vulnerable,
                        format!("benign id command output observed from {path}"),
                    )
                    .with_evidence(evidence),
                );
            }
        }
    }
    None
}

pub fn record(request: &Request, response: &Response) -> Evidence {
    Evidence::new(request.excerpt(), response.excerpt())
}

pub fn any_marker(response: &Response, markers: &[&'static str]) -> Option<&'static str> {
    let text = response.body_text();
    markers
        .iter()
        .find(|marker| text.contains(*marker))
        .copied()
}

pub fn probe_paths(
    ctx: &RunContext,
    meta: &Meta,
    paths: &[String],
    markers: &[&'static str],
) -> CheckResult {
    let mut evidence = Vec::new();
    let mut service_error = false;
    for path in paths {
        let request = Request::get(path);
        match fetch(ctx, &request) {
            Ok(response) => {
                evidence.push(record(&request, &response));
                if response.status >= 500 {
                    service_error = true;
                } else if let Some(marker) = any_marker(&response, markers) {
                    return CheckResult::new(
                        meta.id,
                        meta.cve,
                        meta.title,
                        Verdict::Vulnerable,
                        format!("marker {marker:?} matched in response to {path}"),
                    )
                    .with_evidence(evidence);
                }
            }
            Err(err) => {
                evidence.push(Evidence::new(request.excerpt(), err));
                service_error = true;
            }
        }
    }
    let (verdict, reason) = if service_error {
        (
            Verdict::Unknown,
            "transport error or 5xx during probing".to_string(),
        )
    } else {
        (
            Verdict::Patched,
            format!("{} probes answered without any marker", paths.len()),
        )
    };
    CheckResult::new(meta.id, meta.cve, meta.title, verdict, reason).with_evidence(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_are_unique() {
        let ids = registry_ids();
        let mut seen = Vec::new();
        for id in &ids {
            assert!(!seen.contains(id), "duplicate check id {id}");
            seen.push(id);
        }
        assert_eq!(seen.len(), ids.len());
    }

    #[test]
    fn resolve_all_returns_full_registry() {
        assert_eq!(resolve("all").unwrap().len(), registry_ids().len());
        assert_eq!(resolve("ALL").unwrap().len(), registry_ids().len());
    }

    #[test]
    fn resolve_picks_ids_from_csv_and_deduplicates() {
        let picked = resolve("cve-2021-42013, cve-2021-41773,cve-2021-42013").unwrap();
        let ids: Vec<&str> = picked.iter().map(|check| check.id()).collect();
        assert_eq!(ids, vec!["cve-2021-41773", "cve-2021-42013"]);
    }

    #[test]
    fn resolve_rejects_unknown_ids() {
        let error = match resolve("cve-2021-9999") {
            Err(error) => error,
            Ok(_) => panic!("expected unknown check id error"),
        };
        assert!(error.contains("cve-2021-9999"));
        assert!(error.contains("unknown check id"));
    }

    #[test]
    fn resolve_rejects_empty_selection() {
        assert!(resolve("").is_err());
        assert!(resolve(" , ").is_err());
    }

    #[test]
    fn run_selected_reports_no_tls_for_https_targets() {
        let target = crate::http::parse_target("https://example.test").unwrap();
        let options = RunOptions::default();
        let results = run_selected(&target, &resolve("all").unwrap(), &options);
        for result in &results {
            assert_eq!(result.verdict, Verdict::Unknown);
            assert!(result.reason.contains("no-tls"));
        }
    }
}
