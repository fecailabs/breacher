use crate::checks::{fetch, record, Check, Meta, RunContext};
use crate::http::Request;
use crate::minirex::Pattern;
use crate::verdict::{CheckResult, Evidence, Verdict};

pub struct Banner;

static META: Meta = Meta {
    id: "banner",
    cve: "-",
    title: "Server banner version match",
    description: "Matches the Server and X-Powered-By response banners against the --regex pattern to flag outdated software versions.",
};

fn banner_of(response: &crate::http::Response) -> Option<String> {
    for name in ["server", "x-powered-by"] {
        if let Some(value) = response.header(name) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

impl Check for Banner {
    fn id(&self) -> &'static str {
        META.id
    }

    fn cve(&self) -> &'static str {
        META.cve
    }

    fn title(&self) -> &'static str {
        META.title
    }

    fn description(&self) -> &'static str {
        META.description
    }

    fn run(&self, ctx: &RunContext) -> CheckResult {
        let Some(raw) = ctx.regex else {
            return CheckResult::new(
                META.id,
                META.cve,
                META.title,
                Verdict::Unknown,
                "no-regex: supply --regex with a banner pattern to evaluate".to_string(),
            );
        };
        let pattern = match Pattern::compile(raw) {
            Ok(pattern) => pattern,
            Err(err) => {
                return CheckResult::new(
                    META.id,
                    META.cve,
                    META.title,
                    Verdict::Unknown,
                    format!("invalid banner regex: {err}"),
                );
            }
        };
        let request = Request::get("/");
        let response = match fetch(ctx, &request) {
            Ok(response) => response,
            Err(err) => {
                return CheckResult::new(
                    META.id,
                    META.cve,
                    META.title,
                    Verdict::Unknown,
                    format!("probe failed: {err}"),
                )
                .with_evidence(vec![Evidence::new(request.excerpt(), err)]);
            }
        };
        let evidence = vec![record(&request, &response)];
        let Some(banner) = banner_of(&response) else {
            return CheckResult::new(
                META.id,
                META.cve,
                META.title,
                Verdict::Unknown,
                "target answered without a Server or X-Powered-By banner".to_string(),
            )
            .with_evidence(evidence);
        };
        if pattern.is_match(&banner) {
            CheckResult::new(
                META.id,
                META.cve,
                META.title,
                Verdict::Vulnerable,
                format!("banner {banner:?} matches pattern {raw:?}"),
            )
            .with_evidence(evidence)
        } else {
            CheckResult::new(
                META.id,
                META.cve,
                META.title,
                Verdict::Patched,
                format!("banner {banner:?} does not match pattern {raw:?}"),
            )
            .with_evidence(evidence)
        }
    }
}
