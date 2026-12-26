use breacher::catch;
use breacher::checks;
use breacher::cli::{self, Command, Invocation};
use breacher::http::parse_target;
use breacher::report;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let invocation = match cli::parse(&args) {
        Ok(invocation) => invocation,
        Err(message) => {
            eprintln!("breacher: {message}");
            std::process::exit(2);
        }
    };
    let Invocation {
        command,
        json,
        out,
        quiet,
    } = invocation;
    let output = out.as_deref();
    match command {
        Command::Help => println!("{}", cli::usage()),
        Command::Version => println!("breacher {}", env!("CARGO_PKG_VERSION")),
        Command::List => print_registry(json, output),
        Command::Run { target, options } => run_checks(json, output, quiet, target, options),
        Command::Catch { port, window } => catch_hits(json, output, port, window),
    }
}

fn print_registry(json: bool, output: Option<&str>) {
    let registry = checks::registry();
    let text = if json {
        report::render_registry_json(&registry)
    } else {
        report::render_registry_text(&registry)
    };
    emit(output, &text);
}

fn run_checks(
    json: bool,
    output: Option<&str>,
    quiet: bool,
    target: String,
    options: checks::RunOptions,
) {
    let selected = match checks::resolve(&options.selection) {
        Ok(selected) => selected,
        Err(message) => {
            eprintln!("breacher: {message}");
            std::process::exit(2);
        }
    };
    let target = match parse_target(&target) {
        Ok(target) => target,
        Err(message) => {
            eprintln!("breacher: {message}");
            std::process::exit(2);
        }
    };
    let results = checks::run_selected(&target, &selected, &options);
    let base = target.base_url();
    let text = if json {
        report::render_json(&base, &results)
    } else {
        report::render_text(&base, &results, quiet)
    };
    emit(output, &text);
    let any_vulnerable = results.iter().any(|result| result.is_vulnerable());
    std::process::exit(if any_vulnerable { 0 } else { 1 });
}

fn catch_hits(json: bool, output: Option<&str>, port: u16, window: std::time::Duration) {
    let (bound, hits) = match catch::capture("0.0.0.0", port, window) {
        Ok(result) => result,
        Err(err) => {
            eprintln!("breacher: cannot bind catch socket: {err}");
            std::process::exit(2);
        }
    };
    let text = if json {
        report::render_hits_json(bound, &hits)
    } else {
        report::render_hits_text(bound, &hits)
    };
    emit(output, &text);
    std::process::exit(if hits.is_empty() { 1 } else { 0 });
}

fn emit(output: Option<&str>, text: &str) {
    match output {
        Some(path) => {
            if let Err(err) = std::fs::write(path, text) {
                eprintln!("breacher: cannot write output file {path}: {err}");
                std::process::exit(2);
            }
            println!("breacher: wrote {path}");
        }
        None => print!("{text}"),
    }
}
