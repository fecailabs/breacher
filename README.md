# breacher

Public CVE verification runner with evidence-based verdicts for authorised exploitation testing (Rust).

breacher sends benign probes to one plain HTTP target and reports, per check, an evidence-based
verdict: `vulnerable`, `patched` or `unknown`. Every verdict cites the request and the response
excerpt that produced it. breacher never exploits destructively: it reads responses, matches
markers, and (for Log4Shell) observes an out-of-band callback.

## Scope and responsible use

- breacher is verification-only. Each check sends a small number of benign GET requests and
  classifies the response evidence. No payloads are executed on the target by breacher itself;
  the Log4Shell probe string only triggers an LDAP callback when the target is already exploitable,
  and it points at a catch socket you operate.
- Only use breacher against systems you own or are explicitly authorised to assess.
- The checks probe public, well-known CVE paths with read-only semantics. There is no destructive
  exploitation, no write, no upload and no brute force.

## Features

- Check registry of ten public-CVE and exposure verifications, printable with `breacher list`
  (tests: `tests/registry.rs`, `tests/cli.rs::list_prints_the_whole_registry`).
- Evidence-based verdicts: every result carries the request line, response status, notable headers
  and a body excerpt that justifies the verdict (unit tests: `src/verdict.rs`, `src/report.rs`;
  integration tests: `tests/*.rs`).
- CVE-2021-41773 / CVE-2021-42013 style Apache path traversal probes (`/../`, `.%2e`, `....//`,
  `..%252f` variants) with `root:x:0:` marker detection, asserting the exact encoded request lines
  (tests: `tests/traversal.rs`).
- CVE-2020-3452 style Cisco ASA traversal path pair and CVE-2019-11510 style Pulse Secure
  traversal with marker detection (tests: `tests/traversal.rs`).
- CVE-2021-44228 Log4Shell verification: benign `${jndi:ldap://...}` strings in `X-Api-Version`
  and `User-Agent`; vulnerable only when a callback lands on the collaborator catch socket,
  `unknown/needs-oob` otherwise (tests: `tests/oob.rs`).
- `breacher catch` mode: a TCP catch socket that logs protocol line plus source address of every
  callback, with text and JSON reports and an in-process session during `run` when
  `--collaborator`/`--listen` are given (tests: `src/catch.rs`,
  `tests/cli.rs::catch_mode_logs_hit_with_source_port`, `tests/oob.rs`).
- Spring Boot actuator exposure via `/actuator/env` (200 + JSON) and `/actuator/heapdump`
  (200 + `application/octet-stream`), judged on status plus content type (tests: `tests/exposure.rs`).
- `/.env` and `/.git/config` exposure with credential and repository markers (tests: `tests/exposure.rs`).
- CVE-2017-7529 style Nginx range filter overflow: benign oversized negative `Range` probe compared
  against a baseline response to spot extra leaked bytes (tests: `tests/overflow.rs`).
- `banner` mode: match `Server`/`X-Powered-By` banners against a `--regex` pattern using the
  bundled minimal regex engine (literals, `.`, `*`, `+`, `\` escapes) to flag outdated versions
  (tests: `src/minirex.rs`, `tests/banner.rs`).
- Std-only HTTP/1.1 client over `TcpStream` with connect/read/write timeouts and connection-close
  reads; it follows no redirects and speaks no TLS (tests: `src/http.rs`).
- Text and `--json` reporting, `-o` output files, `-q` quiet tables; deterministic exit codes
  (tests: `tests/cli.rs`, JSON decoding via the test-side parser in `tests/common/json.rs`).
- Zero dependencies: the whole tool is built from the Rust standard library, and all tests run
  offline against mock HTTP servers implemented with `std::net::TcpListener` in `tests/common/`.

## Install

```bash
git clone https://github.com/fecailabs/breacher
cd breacher
cargo build --release
./target/release/breacher help
```

Rust 1.70 or newer (edition 2021). No third-party crates.

## Usage

```bash
breacher list [--json]
breacher run <http://target> [flags]
breacher catch [--port N] [--timeout SECONDS] [flags]
```

### Modes

| Mode | Exit 0 | Exit 1 | Exit 2 |
| --- | --- | --- | --- |
| `list` | registry printed | never | bad flag |
| `run` | at least one `vulnerable` verdict | nothing vulnerable | usage error, unknown check id, bad target |
| `catch` | at least one hit | no hits | port unavailable |

### Options

| Flag | Modes | Meaning |
| --- | --- | --- |
| `--checks <all\|ids>` | `run` | comma separated check ids or `all` (default `all`) |
| `--collaborator <host>` | `run` | host advertised in the `${jndi:ldap://host:port/}` payload |
| `--listen <port>` | `run` | port of the in-process catch socket, default `1389`; `0` picks a free port |
| `--regex <pattern>` | `run` | banner pattern for the `banner` check, e.g. `Apache/2\.4\.4` |
| `-t <seconds>`, `--timeout <seconds>` | `run`, `catch` | socket timeout (default 10); catch wait window (default 60) |
| `-k` | `run`, `catch` | accepted no-op; see the plain-HTTP note below |
| `--json` | all | machine readable output |
| `-o <file>` | all | write the report to a file instead of stdout |
| `-q`, `--quiet` | all | omit evidence blocks in text output |
| `-version` | all | print version |

### Checks

| ID | CVE | What it verifies |
| --- | --- | --- |
| `cve-2021-41773` | CVE-2021-41773 | Apache encoded traversal under `/cgi-bin` and `/icons`, passwd marker |
| `cve-2021-42013` | CVE-2021-42013 | Apache double-encoded traversal (`....//`, `..%252f`), passwd marker |
| `cve-2020-3452` | CVE-2020-3452 | Cisco ASA `+CSCOU/+CSCOT` traversal path pair, listing or passwd marker |
| `cve-2019-11510` | CVE-2019-11510 | Pulse Secure `dana-ws`/`dana-na` traversal, passwd marker |
| `cve-2021-44228` | CVE-2021-44228 | Log4Shell JNDI probe with callback confirmation on the catch socket |
| `cve-2017-7529` | CVE-2017-7529 | Nginx range overflow leak via oversized negative `Range` |
| `actuator` | - | Spring Boot `/actuator/env` and `/actuator/heapdump` exposure |
| `envfile` | - | `/.env` credential style markers |
| `gitconfig` | - | `/.git/config` repository markers |
| `banner` | - | `Server`/`X-Powered-By` banner regex match for old versions |

### Verdicts

- `vulnerable`: response evidence matched the check marker (or a callback arrived on the catch
  socket), so the behaviour associated with the CVE is observable.
- `patched`: all probes were answered by the service and no marker appeared.
- `unknown`: transport error, 5xx responses, a check that needs more input (`banner` without
  `--regex`, Log4Shell without a collaborator), https targets, or an unavailable catch port.

## Sample output

`breacher list`:

```text
ID                 CVE            DESCRIPTION
cve-2021-41773     CVE-2021-41773 Sends encoded traversal probes under /cgi-bin and /icons and looks for the passwd marker in responses.
cve-2021-42013     CVE-2021-42013 Sends double-encoded traversal probes (....// and ..%252f) under /cgi-bin and /icons and looks for the passwd marker.
cve-2020-3452      CVE-2020-3452  Probes the +CSCOU and +CSCOT traversal path pair and looks for passwd or file listing markers.
cve-2019-11510     CVE-2019-11510 Probes published dana-ws and dana-na traversal paths and looks for the passwd marker in responses.
cve-2021-44228     CVE-2021-44228 Sends benign ${jndi:ldap://...} probe strings in X-Api-Version and User-Agent and confirms exploitation only through a callback on the collaborator catch socket.
actuator           -              Probes /actuator/env and /actuator/heapdump and judges them on status code and content type.
envfile            -              Fetches /.env and looks for credential style assignment markers in the body.
gitconfig          -              Fetches /.git/config and looks for git repository section markers in the body.
cve-2017-7529      CVE-2017-7529  Sends an oversized negative Range header and compares the 206 body against the baseline to spot the memory leak.
banner             -              Matches the Server and X-Powered-By banners against the --regex pattern to flag outdated software versions.

10 checks registered
```

`breacher run` against a local mock that serves files outside its web root:

```text
target: http://127.0.0.1:8601
CHECK              CVE            VERDICT    REASON
cve-2021-41773     CVE-2021-41773 vulnerable marker "root:x:0:" matched in response to /cgi-bin/../../etc/passwd

[cve-2021-41773]
  evidence 1 request: GET /cgi-bin/../../etc/passwd HTTP/1.1
  evidence 1 response: HTTP/1.1 200 OK
server: Apache/2.4.49 (Unix)
content-type: text/plain

root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin


summary: 1 vulnerable, 0 patched, 0 unknown
```

`breacher run` against a server that normalises traversal paths (real `python -m http.server`):

```text
target: http://127.0.0.1:8600
CHECK              CVE            VERDICT    REASON
cve-2021-41773     CVE-2021-41773 patched 4 probes answered without any marker
cve-2021-42013     CVE-2021-42013 patched 3 probes answered without any marker

summary: 0 vulnerable, 2 patched, 0 unknown
```

`breacher catch` receiving a callback (source address is logged with the protocol line):

```text
catch socket listening on port 13899
hit 1 at 1798251481 from 127.0.0.1:54892 line: 0 breacher44228 ldap callback
summary: 1 hits
```

`breacher run ... --json` decodes as:

```json
{"target": "http://127.0.0.1:8601", "results": [{"id": "cve-2021-41773", "cve": "CVE-2021-41773", "title": "...", "verdict": "vulnerable", "reason": "...", "evidence": [{"request": "GET /cgi-bin/../../etc/passwd HTTP/1.1", "response": "HTTP/1.1 200 OK"}]}]}
```

## Log4Shell workflow

1. Without a collaborator: `breacher run http://target --checks cve-2021-44228` sends the probe and
   reports `unknown` with a `needs-oob` reason plus the request evidence.
2. With `--collaborator 127.0.0.1 --listen 1389`: breacher runs a catch socket in-process, embeds
   `${jndi:ldap://127.0.0.1:1389/breacher44228}` in `X-Api-Version` and `User-Agent`, and reports
   `vulnerable` only if a callback with the token arrives; otherwise `unknown`.
3. On a remote collaborator box run `breacher catch --port 1389` there and correlate the logged
   token yourself; `breacher run` without the local catch socket still records the probe evidence.

## Plain HTTP only

The bundled HTTP client is a minimal HTTP/1.1 implementation over `std::net::TcpStream`. It speaks
plain `http://` only, follows no redirects, and has no TLS stack. `-k` is accepted for
compatibility but is a documented no-op: `https://` targets are never contacted, and every check
reports `unknown` with a `no-tls` reason instead. There are no external crates, so TLS cannot be
added without dependencies by design.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All tests are deterministic and offline: mock HTTP servers, catch sockets and CLI runs use
`std::net::TcpListener` on loopback only. `tests/registry.rs` pins the check registry,
`tests/traversal.rs`, `tests/exposure.rs`, `tests/oob.rs`, `tests/overflow.rs` and
`tests/banner.rs` cover vulnerable, patched and unknown fixtures per check, and `tests/cli.rs`
exercises the binary end to end, including exit codes and JSON decoding.

## License

MIT, see [LICENSE](LICENSE).
