use crate::checks::{fetch, record, Check, Meta, RunContext};
use crate::http::Request;
use crate::verdict::{CheckResult, Evidence, Verdict};

pub struct Actuator;

static META: Meta = Meta {
    id: "actuator",
    cve: "-",
    title: "Spring Boot actuator endpoints exposed",
    description: "Probes /actuator/env and /actuator/heapdump and judges them on status code and content type.",
};

fn content_type(response: &crate::http::Response) -> String {
    response
        .header("content-type")
        .unwrap_or_default()
        .to_string()
}

impl Check for Actuator {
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
        let env = Request::get("/actuator/env");
        let heapdump = Request::get("/actuator/heapdump");
        let mut evidence = Vec::new();
        let mut hits = Vec::new();
        let mut service_error = false;
        for (request, expects) in [(&env, "json"), (&heapdump, "octet-stream")] {
            match fetch(ctx, request) {
                Ok(response) => {
                    evidence.push(record(request, &response));
                    if response.status >= 500 {
                        service_error = true;
                    } else if response.status == 200 && content_type(&response).contains(expects) {
                        hits.push(request.path.clone());
                    }
                }
                Err(err) => {
                    evidence.push(Evidence::new(request.excerpt(), err));
                    service_error = true;
                }
            }
        }
        if !hits.is_empty() {
            return CheckResult::new(
                META.id,
                META.cve,
                META.title,
                Verdict::Vulnerable,
                format!(
                    "actuator endpoints answered with 200 and expected content type: {}",
                    hits.join(", ")
                ),
            )
            .with_evidence(evidence);
        }
        let (verdict, reason) = if service_error {
            (
                Verdict::Unknown,
                "transport error or 5xx during probing".to_string(),
            )
        } else {
            (
                Verdict::Patched,
                "no actuator endpoint returned 200 with the expected content type".to_string(),
            )
        };
        CheckResult::new(META.id, META.cve, META.title, verdict, reason).with_evidence(evidence)
    }
}
