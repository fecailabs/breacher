use crate::checks::{probe_paths, Check, Meta, RunContext};
use crate::verdict::CheckResult;

pub struct GitConfig;

static META: Meta = Meta {
    id: "gitconfig",
    cve: "-",
    title: "Exposed .git/config repository metadata",
    description: "Fetches /.git/config and looks for git repository section markers in the body.",
};

fn paths() -> Vec<String> {
    vec!["/.git/config".to_string()]
}

impl Check for GitConfig {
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
        probe_paths(
            ctx,
            &META,
            &paths(),
            &["[core]", "[remote", "[branch", "repositoryformatversion"],
        )
    }
}
