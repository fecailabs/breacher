use std::time::Duration;

use breacher::cli::{parse, usage, Command};

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

#[test]
fn parse_list_defaults_to_text() {
    let invocation = parse(&args(&["list"])).unwrap();
    assert!(matches!(invocation.command, Command::List));
    assert!(!invocation.json);
}

#[test]
fn parse_list_accepts_json_flag() {
    let invocation = parse(&args(&["list", "--json"])).unwrap();
    assert!(invocation.json);
}

#[test]
fn parse_run_defaults_and_target() {
    let invocation = parse(&args(&["run", "http://target.test"])).unwrap();
    match invocation.command {
        Command::Run { target, options } => {
            assert_eq!(target, "http://target.test");
            assert_eq!(options.selection, "all");
            assert_eq!(options.timeout, Duration::from_secs(10));
            assert_eq!(options.listen_port, 1389);
            assert!(options.collaborator.is_none());
            assert!(options.regex.is_none());
        }
        _ => panic!("expected run command"),
    }
}

#[test]
fn parse_run_reads_all_flags() {
    let invocation = parse(&args(&[
        "run",
        "http://target.test",
        "--checks",
        "cve-2021-41773,banner",
        "--collaborator",
        "127.0.0.1",
        "--listen",
        "9000",
        "--regex",
        "Apache/2\\.4\\.4",
        "-t",
        "3",
        "-k",
        "--json",
        "-q",
    ]))
    .unwrap();
    assert!(invocation.json);
    assert!(invocation.quiet);
    assert!(invocation.out.is_none());
    match invocation.command {
        Command::Run { options, .. } => {
            assert_eq!(options.selection, "cve-2021-41773,banner");
            assert_eq!(options.collaborator.as_deref(), Some("127.0.0.1"));
            assert_eq!(options.listen_port, 9000);
            assert_eq!(options.regex.as_deref(), Some("Apache/2\\.4\\.4"));
            assert_eq!(options.timeout, Duration::from_secs(3));
        }
        _ => panic!("expected run command"),
    }
}

#[test]
fn parse_run_accepts_k_and_output_file() {
    let invocation = parse(&args(&["run", "http://t.test", "-k", "-o", "out.txt"])).unwrap();
    assert_eq!(invocation.out.as_deref(), Some("out.txt"));
    match invocation.command {
        Command::Run { options, .. } => {
            assert_eq!(options.timeout, Duration::from_secs(10));
        }
        _ => panic!("expected run command"),
    }
}

#[test]
fn parse_run_requires_one_target() {
    assert!(parse(&args(&["run"])).is_err());
    assert!(parse(&args(&["run", "http://a.test", "http://b.test"])).is_err());
}

#[test]
fn parse_run_rejects_unknown_flags() {
    assert!(parse(&args(&["run", "http://t.test", "--wat"])).is_err());
}

#[test]
fn parse_run_rejects_missing_flag_values() {
    assert!(parse(&args(&["run", "http://t.test", "--checks"])).is_err());
    assert!(parse(&args(&["run", "http://t.test", "--collaborator"])).is_err());
    assert!(parse(&args(&["run", "http://t.test", "--regex"])).is_err());
    assert!(parse(&args(&["run", "http://t.test", "-o"])).is_err());
}

#[test]
fn parse_catch_defaults_port_and_window() {
    let invocation = parse(&args(&["catch"])).unwrap();
    match invocation.command {
        Command::Catch { port, window } => {
            assert_eq!(port, 1389);
            assert_eq!(window, Duration::from_secs(60));
        }
        _ => panic!("expected catch command"),
    }
}

#[test]
fn parse_catch_reads_port_and_timeout() {
    let invocation = parse(&args(&[
        "catch",
        "--port",
        "1389",
        "--timeout",
        "5",
        "--json",
        "-o",
        "hits.json",
    ]))
    .unwrap();
    assert!(invocation.json);
    assert_eq!(invocation.out.as_deref(), Some("hits.json"));
    match invocation.command {
        Command::Catch { port, window } => {
            assert_eq!(port, 1389);
            assert_eq!(window, Duration::from_secs(5));
        }
        _ => panic!("expected catch command"),
    }
}

#[test]
fn parse_catch_supports_t_alias_for_timeout() {
    let invocation = parse(&args(&["catch", "-t", "2"])).unwrap();
    match invocation.command {
        Command::Catch { window, .. } => assert_eq!(window, Duration::from_secs(2)),
        _ => panic!("expected catch command"),
    }
}

#[test]
fn parse_catch_rejects_unknown_flags_and_bad_ports() {
    assert!(parse(&args(&["catch", "--wat"])).is_err());
    assert!(parse(&args(&["catch", "--port", "notaport"])).is_err());
    assert!(parse(&args(&["catch", "--timeout", "abc"])).is_err());
    assert!(parse(&args(&["catch", "--timeout", "0"])).is_err());
}

#[test]
fn parse_rejects_unknown_command_and_empty_args() {
    assert!(parse(&args(&["exploit"])).is_err());
    assert!(parse(&args(&[])).is_err());
}

#[test]
fn parse_help_and_version() {
    let help = parse(&args(&["help"])).unwrap();
    assert!(matches!(help.command, Command::Help));
    let version = parse(&args(&["-version"])).unwrap();
    assert!(matches!(version.command, Command::Version));
}

#[test]
fn parse_run_rejects_zero_and_bad_timeouts() {
    assert!(parse(&args(&["run", "http://t.test", "-t", "0"])).is_err());
    assert!(parse(&args(&["run", "http://t.test", "--listen", "notaport"])).is_err());
}

#[test]
fn usage_documents_commands_and_exit_codes() {
    let text = usage();
    assert!(text.contains("list"));
    assert!(text.contains("run"));
    assert!(text.contains("catch"));
    assert!(text.contains("--collaborator"));
    assert!(text.contains("--regex"));
    assert!(text.contains("EXIT CODES"));
}
