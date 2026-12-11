# EVILWAF - Changelog

All notable changes to the EVILWAF project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Fixed
- A proxied HTTP/2 connection is no longer closed after a fixed 120-240 s while streams (SSE, gRPC, large downloads) are still active (#204). It ends when a side closes or goes idle; a 6 h backstop guards against a stuck pump. A client `RST_STREAM` was already relayed upstream.
- HTTP/1 and HTTP/2 relay leftovers (#205): an advisor retry now goes out on a fresh upstream socket (the first was sent `Connection: close`, so resending on it never worked); a failed MITM handshake no longer opens a leaked upstream connection or counts as tunnelled; `H2Connection._ended` drops a stream once h2 reports it closed instead of growing for the life of the connection.
- CLI: `--listen-port`/`--tor-control-port` must be 1-65535 and `--tor-rotate-every` >= 1; the target must be http(s); `--server-ip` must be an IP address and, unless `--allow-private-origin` is given, globally routable; a busy port prints a message instead of a traceback; `--auto-hunt` with stdin closed exits 1 instead of silently exiting 0; SIGINT/SIGTERM raise `KeyboardInterrupt` so the run loop's cleanup is reachable (#212).
- `TLSFingerprinter.get_session` raises on an unknown identifier instead of silently substituting a random one (`rotation_rotate` reports it as a tool error); `_fetch_url` caps the body at 5 MiB and drops credential headers on cross-host redirects; `ca_certs/` and `output/` are git- and docker-ignored (#214, partly: the `evilwaf-tor` compose profile, HEALTHCHECK, build-toolchain removal and bind-mount ownership are not changed).
- MCP server: session and hunt state is read under the server lock (`_resolve_session`, `resources/list`, `origin_hunt_status`/`origin_hunt_list`; the lock is now re-entrant); `request_send` reads at most 1 MiB of a response body and reports `response_truncated`; a synchronous `origin_hunt` without a `deadline` defaults to 900 s and counts against the same cap as background hunts (#194, partly: idle-session eviction mid-call, `Host` header validation on the HTTP transport and batch error-code parity are not changed).
- `waf_detect` fetches through a session pinned to the policy-vetted address (`destination_policy.pinned_session`): every TCP connection resolves, vets and connects in one step, so a short-TTL DNS answer cannot flip to an internal address between the scope check and the request; redirect hops are covered the same way. `trust_env` is off so `HTTP(S)_PROXY` cannot route around the policy (#188).
- Origin hunt: zone transfer now resolves the nameserver to an address (it passed a hostname to `dns.query.xfr` and never fired); VirusTotal v3 `attributes.ip_address` is parsed; wildcard-DNS answers are dropped from subdomain brute-force; cross-source counts and `details["sources"]` count distinct scanners, and a correlated IP is verified once; `extra_waf_ranges` is honoured (#211).
- `_is_waf_ip` no longer fails open on a malformed range: the built-in `2600:1480::/24` has host bits set and used to raise inside the lookup, silently disabling every later vendor range and `extra_waf_ranges`.
- Release image: build and scan before pushing, with the same Trivy config and `.trivyignore` as the smoke job, so a failing scan can no longer leave a vulnerable `latest` published (#213).
- Origin hunt: the SSL-cert, CNAME-chain, SPF, header-leak, cloud, Shodan and ASN scanners now drop non-global addresses (127.0.0.1, 10/8, 100.64/10, ...) before reporting or probing them, so `--auto-hunt` can no longer offer a loopback address as the origin (#209).
- CLI: the headless request log and the Active Techniques panel keep updating after the record buffer is full. They tail a monotonic `RecordStore.records_since()` counter instead of comparing buffer lengths, which stop growing at the cap (#208).
- HTTP/2: request and response trailers (gRPC `grpc-status`) are forwarded instead
  of being dropped and the stream ended with an empty DATA frame (#199).
- HTTP/2: when the origin sends GOAWAY, in-flight streams are failed at once (a
  stream above `last_stream_id` is reset with REFUSED_STREAM so the client can
  retry) and the relay closes, instead of the client waiting until its own timeout
  and the handler blocking for up to 120 s. The h2 library cannot receive frames
  after a GOAWAY, so streams cannot be drained (#198).
- HTTP/2: an origin's `RST_STREAM` is relayed to the client (it used to wait for a
  stream that would never finish); a client's reset is relayed to the origin so it frees its concurrency slot
  (#195, part of #204).
- HTTP/2: header bytes that are not UTF-8 close the connection instead of killing
  the reader thread and leaving the relay hung until the idle timeout (#196).
- HTTP/1: HEAD, 1xx, 204 and 304 responses no longer fail as truncated when they
  carry a `Content-Length` (#197); `Expect: 100-continue` is not forwarded, so the
  interim 100 is never mistaken for the final response (#200).
- HTTP/1: a bare LF/CR/NUL in a header block is refused (header smuggling) and is
  stripped from forwarded values (#203); pipelined bytes are no longer merged into
  the previous request's body, an oversized or non-numeric `Content-Length` is
  refused instead of crashing the handler, and the forwarder no longer duplicates
  the origin's `Server`/`Date` or leaks the BaseHTTP banner (part of #205).
- `request_send`/`request_replay` accept only http(s) targets; `ftp://` and `file://`
  used to be opened directly by urllib, bypassing the proxy and the destination
  policy (#189).
- `DestinationPolicy` no longer treats NAT64 (`64:ff9b::/96`), IPv4-compatible
  (`::/96`) and site-local (`fec0::/10`) addresses as public (#193).
- Redaction: deeply nested JSON bodies are dropped instead of raising
  `RecursionError` out of the capture path (#201); `pass`, `passcode`,
  `passphrase`, `pw`, `ssn`, `bearer` and `access_key` names are redacted (#202).
- `waf_detect`: the `x-cache`/`x-served-by`/`x-powered-by` body patterns no longer
  go quadratic (they scanned to the end of a 1 MiB body per occurrence), header
  values are bounded before matching, and a bogus server charset no longer raises
  (#186, #192).
- `origin_hunt_start` no longer leaves a zombie "running" hunt when its arguments
  are rejected, which used to exhaust the hunt cap until restart (#187).
- MCP stdio/HTTP: deeply nested JSON, invalid UTF-8 and huge integers get a
  parse error instead of killing the loop or dropping the connection (#190); the
  HTTP request log escapes control characters (#191).
- `_float_arg` rejects NaN/inf, and `extract_host` raises `ScopeError` rather
  than `ValueError` for NFKC-unsafe hosts (#192).
- Upstream proxy liveness fails closed (#166). When none of the configured proxies answers a connection through to the probe target, `ProxyRotator` raises instead of keeping the unverified list. The target is `check.torproject.org:443` by default; `EVILWAF_PROXY_PROBE=host:port` (or `probe_target=`) changes it and `off` skips the probe. Proxies are probed concurrently.
- Tor control hardening (#167). The control password is sent only to a port that answers `PROTOCOLINFO` like Tor, so another local listener on 9051-9069 never receives it; port and proxy probing is concurrent (start-up was up to ~100 s with Tor absent); rotation is serialised so concurrent callers cannot skip the rate limit, and the shared counters are read under the lock.
- `--tor-password-file` and `EVILWAF_TOR_PASSWORD` supply the Tor control password without exposing it in `ps` (#168). `--tor-password` still works but warns; a group/world-readable password file warns too.
- `request_send`/`request_replay` rate limit is server-wide (#161). The budget used to live on each proxy session, so `proxy_stop`/`proxy_start` reset it and N sessions allowed N times the limit; it now belongs to the server. (The proxy's own upstream retries are still not counted.)
- `waf_detect` streams the response and reads at most 1 MiB (`WAF_DETECT_MAX_BYTES`), reporting `body_truncated`, so an in-scope host cannot exhaust memory with a huge body (#164). `DestinationPolicy.create_connection` now tries every vetted address in resolver order inside one overall deadline instead of only the first, so a dead AAAA record no longer fails a host that works over IPv4.
- Supply-chain hardening (#169). `ci.yml` declares `permissions: contents: read`. `requirements.lock` is compiled with `--generate-hashes` and every install of it (CI, CodeQL, performance, Dockerfile, docs) uses `--require-hashes`, so a tampered or substituted package fails the install. `pip` is pinned (26.3) instead of `--upgrade`d in CI and the image. Pins are unchanged; only hashes were added. `requirements-dev.txt` is still unhashed.
- Origin-hunt candidates are now filtered and probed only when globally routable (#159). `_is_private_ip` uses `is_global` (plus a check of IPv4 embedded in IPv6 mapped/NAT64 forms) instead of `is_private`, so shared address space such as 100.64.0.0/10 (Alibaba metadata 100.100.100.200), multicast and reserved ranges are rejected. `OriginVerifier.verify_cert`/`verify_http` and the ASN prefix scan refuse non-routable addresses before any connection, and the GitHub-leak scanner uses the same check.
- MCP HTTP transport hardening (#162, #163). A non-ASCII `Authorization` or `Mcp-Session-Id` header made `secrets.compare_digest` raise `TypeError` before authentication, dropping the connection with a traceback instead of answering 401; both are now compared as bytes. Request reads now share one overall deadline (`request_timeout`, re-armed per request on a kept-alive connection), so a client trickling header bytes can no longer hold one of the 32 connection slots indefinitely; the per-body deadline is folded into it.
- `proxy_start` refuses non-loopback `listen_host` values (#160). The proxy has no client authentication, so a model-chosen `0.0.0.0` exposed an open forward proxy; the HTTP transport already refused non-loopback binds by default. Operators can opt in with `EVILWAF_MCP_ALLOW_REMOTE_LISTEN=1`.
- Redaction covers URL-bearing headers and multipart bodies (#156). Under the default `redact` policy `Referer`, `Location`, `Content-Location` and `Origin` values now have userinfo and sensitive query and fragment values redacted (`Referer: ...?access_token=...`, `Location: /cb?code=...#id_token=...`), and `multipart/form-data` bodies are redacted per part: sensitive field names (including after a `filename=` parameter) and unnamed parts have their content replaced, and a multipart body without a boundary is dropped.
- Chunked request bodies are no longer dropped on the plain-HTTP proxy path (#155). The handler read only `Content-Length`, so a chunked POST reached the origin with an empty body. It now decodes chunked bodies (trailers included, so nothing is left on the connection), answers 400 for a cut-short or malformed body or ambiguous framing (Content-Length with Transfer-Encoding, duplicate or non-numeric lengths) and 413 over the 32 MiB budget, and no longer treats a body read error as an empty body.
- Fixed a race that could leave the HTTP/2 relay waiting out its read timeout after a protocol error (follow-up to #151). The best-effort GOAWAY flush in `recv_events` could raise `BrokenPipeError` once the relay had shut the socket, killing the reader thread before it queued its end-of-stream sentinel; the flush is now suppressed and the reader always queues the sentinel, whatever ended it. Seen as a flaky CI failure (about 6 in 100 runs under load, 0 in 100 after).
- HTTP/1 message framing no longer forwards partial bodies as complete (#153, #154, #157). `H1Parser.read_message` raises `TruncatedMessage` when a Content-Length or chunked body is cut short by EOF, a timeout or a malformed chunk size (the relay drops the connection, the plain-HTTP path answers 502 with `transport_error`), instead of returning what arrived; a response with neither length nor chunking is now read until the peer closes (not for HEAD, 1xx, 204 or 304) instead of keeping only the bytes that came with the headers; `Content-Length` must be plain ASCII digits (`str.isdigit()` accepted `\u00b2`, and `int()` then crashed the handler thread); chunk sizes must be plain hex.
- `CONNECT *:443` can no longer poison the CA certificate cache (#152). `*` is now rejected in `parse_authority`, and `CertificateAuthority.get_certificate_for_host` refuses any name containing `*`. Before, the CA minted and cached a certificate for host `*`, which `_asterisk_forms` then returned for every later host until restart.
- A malformed HTTP/2 frame no longer hangs the relay (#151). `H2Connection.recv_events` now treats an h2 `ProtocolError` as a closed connection instead of letting it kill the reader thread without a sentinel, and when either side closes the relay shuts both down, so the other pump stops at once instead of waiting out its 30 s read timeout and the 120 s join (up to about 240 s holding both sockets).
- Invalid upstream proxy URLs fail closed (#165). `ProxyRotator` used to drop URLs with an unknown scheme or no host, and when none were left `create_connection` connected directly, sending the user's real address to the target with no error. `ProxyRotator.validate` now raises `ValueError` naming every rejected URL, the constructor uses it, and the CLI validates `--upstream-proxy` and `--proxy-file` entries and exits before any traffic. A proxy URL with no host (for example `socks5://`) is rejected too.
- HTTP/2 requests and responses with no body (GET, HEAD, DELETE, 204) are no longer reset (#150). `H2Connection.end_stream` is now idempotent: h2 reports END_STREAM-on-HEADERS both on the header event and as a separate `StreamEnded`, and ending the upstream stream twice raised `ProtocolError`, so every bodiless request failed with a 502 `transport_error` although the origin had answered it.
- Scope bypass via host-parsing disagreement (#158): `extract_host` now rejects backslashes and control characters, and `DestinationPolicy.check_url` refuses a URL whose host urllib3 (what `requests` uses) would fetch differs from the host that was authorised, so `http://169.254.169.254\\@ok.com/` no longer passes as `ok.com`. Redirect hops go through the same check.

### Changed
- Modules moved under the `evilwaf` namespace (#73): `core` and `chemistry` are now `evilwaf.core` and `evilwaf.chemistry`, and the former top-level `evilwaf.py` is `evilwaf/cli.py`. The installed distribution no longer ships bare top-level `core` or `chemistry` packages, removing the collision risk that kept this project off any index; see `docs/MCP_SERVER.md`. Entry points are now `evilwaf.cli:main` and `evilwaf.core.mcp_server:main`. `chemistry/data/*` is resolved via `importlib.resources` rather than `__file__`. No compatibility shim is kept for `import core.*` / `import chemistry.*`; anything importing those bare names must switch to `evilwaf.core.*` / `evilwaf.chemistry.*`. Run the CLI as `python -m evilwaf.cli ...` or via the `evilwaf` console script; the MCP server as `python -m evilwaf.core.mcp_server` or `evilwaf-mcp`.
- Moved to tls-client 2.x (#81): `requirements.in` is `tls-client>=2,<3`, `requirements.lock` pins 2.0.0, and the rotator now uses 2.x identifiers (fixing the six names 2.x removed, which caused 502s on roughly one request in five). 2.x has no Edge identifiers, so the pool uses Chromium ones; desktop Safari stops at 16.0 and newer Safari comes only as iOS. `paired_with_tcp` moved to the `TCP_PAIRING` table, which startup validation now checks. This changes the TLS fingerprints sent on the wire; the bypass-rate comparison against a WAF you are authorised to test has not been run.
- HTTP/2 forwarding follows negotiated flow control and reports failures (FUNC-001, #111). `H2Connection.send_data` sizes each frame from the stream and connection windows and the peer's max frame size instead of a fixed 16 KiB, and waits for a WINDOW_UPDATE (bounded by `H2_FLOW_CONTROL_TIMEOUT`) rather than raising `FlowControlError` on any body over the 64 KiB default window, which the relay used to swallow, dropping the rest of the body. `_flush` now drains everything queued. Socket writes no longer happen under the protocol lock, so two peers sending bulk data cannot deadlock. A stream that cannot be forwarded is reset on both sides and recorded with `transport_error` (e.g. `H2FlowControlError`) and outcome `transport_error`; the receive path distinguishes a timeout from a closed connection (`closed`, `error`).
- Hunt lifecycle has an owner (FUNC-012, #122). `EvilWAFMCPServer.close()` (stdio EOF, HTTP `DELETE`, idle-owner eviction) now cancels every running origin hunt and joins its thread within one 5 s budget, and reports `hunts: {cancelled, still_running}`. A hunt stopped this way has state `cancelled` and is reported as partial. A hunt blocked inside a scanner's own socket call is listed in `still_running` instead of being hidden; its thread is a daemon and cannot keep the process alive.
- Origin scanner deadlines are enforceable (FUNC-009, #119). Scanners use `BoundedExecutor`: when a scanner times out or is cancelled, queued work is cancelled, jobs that already dequeued do nothing, and the event loop is no longer blocked waiting on `ThreadPoolExecutor.shutdown(wait=True)`. A call already in flight cannot be interrupted but is bounded by its own socket/HTTP timeout, and the progress event now reports `abandoned_workers` so a timed-out scanner's leftovers are visible.
- Spool I/O is bounded and off the record buffer lock (FUNC-010, #120). Evicted records go through a bounded queue to one writer thread (`SPOOL_QUEUE_SIZE`); rotation streams the gzip copy instead of reading the whole file; `get_spooled_records` keeps only the newest `limit` entries and reads lines with a hard cap. New metrics: `spool_write_errors`, `spool_dropped_records`, `spool_last_error`, `spool_queue_depth`. Spill is now asynchronous: call `RecordStore.flush_spool()` before reading the file directly (`get_spooled_records` does it for you).
- Records no longer claim transport operations they cannot evidence (FUNC-006, #116). Each record carries `operations` (name -> `requested`/`failed`/`verified`) and `technique` lists only verified ones. TCP/TLS fingerprint profiles are chosen by the engine but never applied to the upstream socket, so they are reported as `requested`, not applied. The protocol is verified only when a response was observed, and Tor is reported as `tor_rotation` (the exit identity changed), not as routing.
- MCP HTTP transport now has explicit single-owner semantics (SEC-007, #105): `initialize` issues an `Mcp-Session-Id` that every later request must present, a second client is refused with `409`, `DELETE` ends only the owner's session, and an idle owner is evicted after 30 minutes. Clients that skip `initialize` or drop the header now get `400`.

### Added
- Pinned GitHub Actions to full commit SHAs for supply-chain hardening.
- Added release smoke workflow (`.github/workflows/release-image-smoke.yml`) to validate Docker build and Trivy scan on PRs and manual runs.
- Added `SECURITY.md` with vulnerability reporting and response targets.
- Added optimization roadmap document: `docs/OPTIMIZATION_PLAN.md`.
- Added performance workflow (`.github/workflows/performance.yml`) with benchmark budgets and artifacts.
- Added benchmark and budget tooling (`benchmarks/proxy_benchmark.py`, `benchmarks/check_budgets.py`, `benchmarks/perf_budgets.json`).
- Added profiling scripts (`scripts/profile_cpu.sh`, `scripts/profile_memory.sh`).
- Added project execution plan (`docs/DEVELOPMENT_PLAN.md`).
- Added CI performance smoke budget gate in main CI workflow.
- Added record spool payload guardrails (oversized record truncation + oversized line skip on readback).

### Changed
- `docker-compose.yml`: commands now carry only evilwaf.py arguments (the entrypoint already runs `python3 /app/evilwaf.py`), proxy services pass `-t ${EVILWAF_TARGET}` and `--listen-host 0.0.0.0`, services are grouped in profiles (`proxy`, `tor`, `hunt`, `headless`, `dev`) so a bare `docker compose up` starts nothing, ports are published on host loopback only, and `evilwaf-dev` overrides the entrypoint to stay running (FUNC-013).
- **Behaviour change (security):** `export_ca_certificates` (and the MCP `proxy_export_ca` tool and CA resource) now export only the public CA certificate; the unencrypted PKCS#12 containing the CA private key is gone. Private-key export is a separate, password-required `export_ca_private_bundle` (encrypted PKCS#12, mode 0600) that is not exposed through MCP (SEC-003).
- Certificate and CA private keys are written with `CertificateAuthority._write_secret_file`: exclusive creation with mode 0600 and an atomic rename. The process-wide `umask` is no longer modified, so concurrent certificate generation cannot weaken permissions or leave an inconsistent umask (SEC-009).
- `TLSFingerprinter` now validates its `client_identifier` names against the installed tls-client's published set at construction and raises `TLSIdentifierError` listing the unknown names, instead of failing individual requests. Validation is skipped when the library publishes no runtime set (tls-client 1.x). Part of #81.
- `OriginVerifier.verify_http` now counts only 2xx/3xx responses as the host serving the target; 4xx (default vhost, block pages, auth walls) no longer counts. Origins that answer 401/403 to direct-IP requests now grade `CERT_MATCH` or `UNVERIFIED` instead of `CONFIRMED`/`CONTENT_MATCH`.
- **Behaviour change:** `OriginResult.verified`, `ReconReport.verified_ips` and the MCP `verified` field now require a certificate covering the target (`CERT_MATCH` or stronger). HTTP reachability alone (`CONTENT_MATCH`) is no longer reported as verified and earns no confidence bonus; the old meaning is available as `OriginResult.has_evidence`.
- Expanded CI type-checking scope to include `core/interceptor.py` and `chemistry/*` modules (with practical import handling).
- Removed CodeQL-wide query exclusion for `py/insecure-protocol`; scanning now relies on code-level mitigations and review.
- Updated release pipeline with pinned actions and hardened reproducibility practices.
- Bounded in-memory proxy record retention via `record_limit` in interceptor factory and runtime.
- Hardened `RecordStore` spill/read paths with size bounds to reduce memory pressure from malformed or oversized spool entries.
- Replaced ad-hoc TLS contexts in origin verification and certificate probes with a hardened client context that enforces certificate validation and modern protocol floors.
- Updated benchmark client requests to use certificate verification by default (removed insecure `verify=False`).

### Security
- Enforced immutable action references (SHA-pinned `uses:`) across CI, CodeQL, and release workflows.
- Closed CodeQL findings for insecure protocol usage in origin recon paths (`py/insecure-protocol`).
- Closed CodeQL finding for request without certificate validation in benchmark tooling (`py/request-without-cert-validation`).

### Planned Improvements
- Refactor scanner orchestration in `chemistry/origin_server_ip.py` to async bounded concurrency.
- Split proxy hot path into dedicated connection/protocol/retry modules for lower latency and easier profiling.
- Introduce bounded record storage and optional file-backed spillover to stabilize memory during long runs.
- Add benchmark gates (latency and memory budgets) as non-regression checks in CI.

## [2.4.0] - 2026-03-05

### Added
- **Transparent MITM Proxy Architecture** — EvilWAF now sits between any tool and target as a fully transparent proxy. No tool-side configuration needed beyond `--proxy`.
- **TCP Fingerprint Rotation** — Per-request TCP stack option manipulation to avoid behavioral detection by WAF engines.
- **TLS Fingerprint Rotation** — Per-request TLS fingerprint rotation (JA3/JA4 style) paired with TCP profiles for consistent transport-layer identity.
- **Tor IP Rotation** — Full Tor integration via stem. Rotates exit node IP automatically every request or every N requests via `--tor-rotate-every`.
- **Origin IP Hunter** — Automated real server IP discovery behind WAF using 10 parallel scanners:
  - DNS history analysis
  - SSL certificate inspection
  - Subdomain enumeration
  - DNS misconfiguration detection
  - Cloud provider leak detection
  - GitHub leak search
  - HTTP header leak analysis
  - Favicon hash matching
  - ASN range scanning
  - Censys integration
- **Direct Origin Bypass Mode** — Once real IP is discovered, all traffic is routed directly to the origin server, skipping the WAF layer entirely.
- **Auto WAF Detection** — Automatically detects and identifies WAF vendor before bypass starts.
- **MITM HTTPS Interception** — Dynamic per-host certificate generation via local CA. Full HTTPS traffic inspection without touching payload.
- **HTTP/2 and HTTP/1.1 Support** — Automatic ALPN negotiation. Handles both H2 and H1 sessions transparently.
- **Response Advisor** — Intelligent retry engine. Automatically retries blocked requests (403, 429, 503) with rotated techniques without user intervention.
- **TUI Dashboard** — Real-time terminal UI built with urwid showing live traffic, active techniques, Tor IP rotation log, and bypass results.
- **Headless Mode** — `--no-tui` flag for scripted and CI/CD usage with stdout traffic table.
- **`--auto-hunt` flag** — Single flag to trigger full origin IP discovery workflow with interactive confirmation.
- **`--server-ip` flag** — Manual origin IP override for direct bypass when IP is already known.
- **CA Certificate Export** — Auto-exports CA in PEM, CER, and P12 formats for browser and system trust installation.
- **Docker support** — Full Dockerfile and entrypoint script with Tor service management included.
- **Optional API key support** — Shodan, SecurityTrails, VirusTotal, Censys via environment variables.

### Removed
- **HTTP/3 bypass technique** — Removed as primary bypass method. QUIC/HTTP3 now used only as ALPN protocol negotiation where server supports it, not as evasion technique.
- **HTTP/2 downgrade bypass technique** — Removed as standalone bypass. H2 handled transparently via ALPN, not as evasion layer.
- **IP rotation via proxy pool** — Replaced entirely by Tor-based rotation with stem control for cleaner, more reliable IP switching.
- **Payload manipulation techniques** — All payload-level bypass logic removed. EvilWAF no longer touches request body, cookies, headers, or query parameters from the proxied tool.
- **WAF-specific tamper logic** — Removed per-WAF tamper scripts. Bypass now operates purely at transport layer.
- **Static bypass technique list** — Removed fixed technique sequences. All techniques now rotate dynamically per request.

### Changed
- **Core architecture rewritten** — From standalone bypass scanner to transparent MITM proxy messenger. EvilWAF is now an orchestration layer, not a payload modifier.
- **Bypass philosophy** — Shifted from "modify what the tool sends" to "change how traffic travels". Payload integrity is now guaranteed.
- **WAF detection** — Moved from scan-time detection to pre-proxy detection. WAF is identified once at startup before any tool traffic flows.
- **Tool integration** — Any tool supporting `--proxy` now works with EvilWAF out of the box. No per-tool configuration required.

### Fixed
- Memory leaks during long proxy sessions with many concurrent connections
- Unicode handling in host headers during MITM handshake
- Certificate cache overflow causing stale cert errors on high-volume scans
- H2 stream ID collision during concurrent request handling
- Tor rotation race condition under high request frequency

---

## [2.3.0] - 2025-12-10

### Added
- Early transparent proxy prototype — initial MITM architecture experiment
- Basic TCP option manipulation module
- Proof of concept Tor rotation via stem

### Changed
- Began migration away from payload-based bypass toward transport-layer approach
- Refactored WAF detector into standalone module

### Fixed
- Proxy tunnel stability issues under sustained load
- SSL handshake failures on TLS 1.3 targets

---

## [2.2.0] - 2025-09-20

### Added
- Advanced firewall bypass techniques
- DNS history bypass techniques
- Cloudflare WAF detection improvements
- DataDome firewall bypass methods
- ModSecurity rule evasion techniques
- Sucuri WAF detection patterns
- Incapsula/Imperva bypass methods
- Fastly CDN detection
- Google Cloud Armor patterns
- StackPath WAF detection
- Docker support with Dockerfile
- Comprehensive .gitignore file
- EditorConfig for code consistency

### Improved
- Banner design with multiple style options
- WAF detection accuracy
- Performance optimization
- Error handling and logging
- Code documentation
- User interface and experience

### Fixed
- DNS history outdated data issues
- False positive WAF detections
- Memory leaks in large-scale scans
- Unicode handling in payloads
- Cross-platform compatibility issues

---

## [2.1.0] - 2024-08-15

### Added
- Basic WAF detection capabilities
- Simple firewall bypass methods
- Initial project structure

### Improved
- Codebase organization
- Basic error handling

---

## [2.0.0] - 2024-07-01

### Added
- Initial project release
- Basic functionality
- Core architecture

---

## Versioning Scheme

- **Major version** (X.0.0): Breaking changes, major rewrites
- **Minor version** (0.X.0): New features, backward compatible
- **Patch version** (0.0.X): Bug fixes, minor improvements

## Release Types

- **Stable**: Production-ready releases
- **Beta**: Feature-complete, testing phase
- **Alpha**: Early access, unstable features

---

## Compatibility

| EvilWAF Version | Python Version | OS Support |
|---|---|---|
| 2.4.x | 3.8+ | Linux, macOS |
| 2.3.x | 3.8+ | Linux, macOS |
| 2.2.x | 3.8+ | Linux, Windows, macOS |
| 2.1.x | 3.7+ | Linux, Windows |
| 2.0.x | 3.6+ | Linux |

---

## Contributing

To contribute to this changelog:
1. Add changes under the appropriate version section
2. Use the format: `- **Component**: Description of change`
3. Categorize changes as Added, Changed, Removed, Fixed, or Security
4. Include issue numbers where applicable: `(#123)`

---

## Links

- [GitHub Repository](https://github.com/matrixleons/evilwaf)
- [Issue Tracker](https://github.com/matrixleons/evilwaf/issues)

---

*This changelog is maintained according to [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).*
