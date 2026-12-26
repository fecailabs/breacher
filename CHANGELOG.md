# Changelog

## 0.1.0

Initial release.

- Verification-only CVE check registry with evidence-based verdicts (vulnerable, patched, unknown):
  CVE-2021-41773, CVE-2021-42013, CVE-2020-3452, CVE-2019-11510 traversal checks, CVE-2021-44228
  Log4Shell with callback confirmation, CVE-2017-7529 Nginx range overflow, Spring Boot actuator
  exposure, `.env` and `.git/config` exposure, and banner regex matching.
- `list`, `run` and `catch` modes with text and JSON reports, `-o` output files, `-q` quiet tables
  and deterministic exit codes (0 vulnerable/hits, 1 clean, 2 errors).
- Std-only HTTP/1.1 client with timeouts over `TcpStream`; plain HTTP only, no redirects, no TLS,
  `-k` accepted as a documented no-op and https targets skipped with `no-tls` verdicts.
- Minimal regex engine (literals, `.`, `*`, `+`, escapes) backing the `banner` check.
- Fully offline deterministic test suite built on `std::net::TcpListener` mock servers covering
  vulnerable, patched and unknown fixtures, exact probe request lines, catch socket hits with
  source ports, registry invariants, CLI behaviour and JSON decoding.
