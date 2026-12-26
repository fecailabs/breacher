use crate::checks::{probe_paths, Check, Meta, RunContext};
use crate::verdict::CheckResult;

pub struct EnvFile;

static META: Meta = Meta {
    id: "envfile",
    cve: "-",
    title: "Exposed .env application configuration",
    description: "Fetches /.env and looks for credential style assignment markers in the body.",
};

fn paths() -> Vec<String> {
    vec!["/.env".to_string()]
}

impl Check for EnvFile {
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
            &[
                "PASSWORD=",
                "SECRET",
                "APP_KEY=",
                "API_KEY",
                "ACCESS_TOKEN",
                "DB_HOST",
            ],
        )
    }
}
