use std::time::Duration;

use crate::checks::RunOptions;

pub enum Command {
    Help,
    Version,
    List,
    Run { target: String, options: RunOptions },
    Catch { port: u16, window: Duration },
}

pub struct Invocation {
    pub command: Command,
    pub json: bool,
    pub out: Option<String>,
    pub quiet: bool,
}

pub fn usage() -> String {
    String::from(
        "breacher 0.1.0\n\
         public CVE verification runner with evidence-based verdicts\n\
         \n\
         USAGE:\n\
         \x20   breacher list [--json]\n\
         \x20   breacher run <http://target> [flags]\n\
         \x20   breacher catch [--port N] [--timeout SECONDS] [flags]\n\
         \n\
         COMMANDS:\n\
         \x20   list      print the check registry (id, CVE, description)\n\
         \x20   run       run selected checks against one plain http target\n\
         \x20   catch     listen on a port and log JNDI style callback lines\n\
         \n\
         RUN FLAGS:\n\
         \x20   --checks <all|ids>     comma separated check ids or all (default all)\n\
         \x20   --collaborator <host>  host advertised in the jndi probe payload\n\
         \x20   --listen <port>        port for the in-process catch socket (default 1389)\n\
         \x20   --regex <pattern>      banner pattern for the banner check, e.g. \"Apache/2\\.4\\.4\"\n\
         \n\
         SHARED FLAGS:\n\
         \x20   -t <seconds>        connect, read and write timeout (default 10)\n\
         \x20   --timeout <seconds> same as -t, catch wait window (default 60)\n\
         \x20   -k                  accepted no-op, plain http only (see README)\n\
         \x20   --json              machine readable output\n\
         \x20   -o <file>           write output to file instead of stdout\n\
         \x20   -q, --quiet         omit evidence blocks in text output\n\
         \x20   -version            print version\n\
         \n\
         EXIT CODES:\n\
         \x20   0 run: at least one vulnerable verdict, catch: at least one hit\n\
         \x20   1 run: nothing vulnerable, catch: no hits\n\
         \x20   2 usage or runtime error\n",
    )
}

fn next_value<'a, I: Iterator<Item = &'a String>>(
    name: &str,
    iter: &mut I,
) -> Result<String, String> {
    match iter.next() {
        Some(value) => Ok(value.clone()),
        None => Err(format!("flag {name} needs a value")),
    }
}

fn parse_seconds(value: &str) -> Result<Duration, String> {
    let seconds = value
        .parse::<u64>()
        .map_err(|_| format!("invalid timeout seconds: {value}"))?;
    if seconds == 0 {
        return Err("timeout must be greater than zero".to_string());
    }
    Ok(Duration::from_secs(seconds))
}

fn parse_port(value: &str, name: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|_| format!("invalid port for {name}: {value}"))
}

pub fn parse(args: &[String]) -> Result<Invocation, String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    match command {
        "-h" | "--help" | "help" => Ok(Invocation {
            command: Command::Help,
            json: false,
            out: None,
            quiet: false,
        }),
        "-version" | "--version" => Ok(Invocation {
            command: Command::Version,
            json: false,
            out: None,
            quiet: false,
        }),
        "list" => parse_list(&args[1..]),
        "run" => parse_run(&args[1..]),
        "catch" => parse_catch(&args[1..]),
        other => Err(format!(
            "unknown command {other}, see breacher help\n\n{}",
            usage()
        )),
    }
}

fn parse_list(args: &[String]) -> Result<Invocation, String> {
    let mut json = false;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else {
            return Err(format!("unknown list flag {arg}, try breacher help"));
        }
    }
    Ok(Invocation {
        command: Command::List,
        json,
        out: None,
        quiet: false,
    })
}

fn parse_run(args: &[String]) -> Result<Invocation, String> {
    let mut remaining: Vec<String> = Vec::new();
    let mut options = RunOptions::default();
    let mut json = false;
    let mut quiet = false;
    let mut out: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--checks" => options.selection = next_value("--checks", &mut iter)?,
            "--collaborator" => {
                options.collaborator = Some(next_value("--collaborator", &mut iter)?)
            }
            "--listen" => {
                options.listen_port = parse_port(&next_value("--listen", &mut iter)?, "--listen")?
            }
            "--regex" => options.regex = Some(next_value("--regex", &mut iter)?),
            "-t" | "--timeout" => options.timeout = parse_seconds(&next_value("-t", &mut iter)?)?,
            "--json" => json = true,
            "-q" | "--quiet" => quiet = true,
            "-k" => {}
            "-o" => out = Some(next_value("-o", &mut iter)?),
            other => remaining.push(other.to_string()),
        }
    }
    if remaining.len() != 1 {
        return Err(format!(
            "breacher run needs exactly one target url, see breacher help\n\n{}",
            usage()
        ));
    }
    Ok(Invocation {
        command: Command::Run {
            target: remaining.remove(0),
            options,
        },
        json,
        out,
        quiet,
    })
}

fn parse_catch(args: &[String]) -> Result<Invocation, String> {
    let mut port = 1389u16;
    let mut window = Duration::from_secs(60);
    let mut json = false;
    let mut quiet = false;
    let mut out: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--port" => port = parse_port(&next_value("--port", &mut iter)?, "--port")?,
            "--timeout" => window = parse_seconds(&next_value("--timeout", &mut iter)?)?,
            "-t" => window = parse_seconds(&next_value("-t", &mut iter)?)?,
            "--json" => json = true,
            "-q" | "--quiet" => quiet = true,
            "-k" => {}
            "-o" => out = Some(next_value("-o", &mut iter)?),
            other => return Err(format!("unknown catch flag {other}, try breacher help")),
        }
    }
    Ok(Invocation {
        command: Command::Catch { port, window },
        json,
        out,
        quiet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
