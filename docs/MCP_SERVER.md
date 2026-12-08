# EvilWAF MCP Server

`core/mcp_server.py` exposes EvilWAF's proxy, WAF-detection, origin-recon and
rotation subsystems as [Model Context Protocol](https://modelcontextprotocol.io)
tools over the **stdio** transport.

It is implemented against the Python standard library only, so adding it does
not change `requirements.lock`, the `pip-audit` surface, or the 100% coverage
gate.

## Authorized Use Only

EvilWAF generates active traffic against a target. When it is driven by a model
instead of a human at a shell, "only test what you are authorized to test"
cannot rely on operator discipline per command. So the server enforces it:

- Every tool that touches the network resolves its target through
  `core/mcp_scope.py` **before** doing any work.
- The scope is **empty by default**. An unconfigured server cannot probe
  anything — every traffic-generating tool refuses.
- `proxy_start` scopes `override_ip` as well as `target`, so origin-direct
  testing cannot be used to reach a host outside the authorized set.

Scope refusals are authorization boundaries. They are returned as tool errors
and should not be retried.

## Configuring Scope

Supply the hosts you are explicitly authorized to test via either variable
(both may be set; entries merge):

```bash
# Inline, comma- or newline-separated
export EVILWAF_MCP_ALLOWED_TARGETS="app.example.com,*.staging.example.com,10.0.0.0/8"

# Or from a file (one entry per line, '#' comments allowed)
export EVILWAF_MCP_SCOPE_FILE=/etc/evilwaf/engagement-scope.txt
```

Entry forms:

| Form | Matches |
| --- | --- |
| `example.com` | that host exactly |
| `*.example.com` | any subdomain, **not** the apex |
| `.example.com` | the apex **and** any subdomain |
| `10.0.0.0/8`, `fd00::/8` | any address inside the network |
| `127.0.0.1`, `fd00::1` | that address exactly |

Hostnames are compared case-insensitively with the trailing dot stripped.
Bare IPv6 literals are recognised before URL parsing, so `fd00::1` is not
silently truncated to `fd00`.

## Installing

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock   # pinned, reproducible
.venv/bin/pip install .                      # provides the console scripts
```

`requirements.lock` stays the reproducible dependency path; installing the
project itself adds the `evilwaf` and `evilwaf-mcp` entry points. Install the
lockfile first, so the pinned versions win over the looser ranges in
`requirements.in`.

## Running

```bash
EVILWAF_MCP_ALLOWED_TARGETS=app.example.com evilwaf-mcp
```

Without installing, the module form works from a clone:

```bash
EVILWAF_MCP_ALLOWED_TARGETS=app.example.com python3 -m core.mcp_server
```

The server reads newline-delimited JSON-RPC 2.0 on stdin and writes responses
on stdout. It starts with no scope rather than refusing to boot, and warns on
stderr so the condition is visible in client logs.

### Claude Code / MCP client registration

Installed, which needs no `cwd` and no `PYTHONPATH`:

```json
{
  "mcpServers": {
    "evilwaf": {
      "command": "/path/to/.venv/bin/evilwaf-mcp",
      "env": {
        "EVILWAF_MCP_ALLOWED_TARGETS": "app.example.com,*.staging.example.com"
      }
    }
  }
}
```

From a clone, without installing:

```json
{
  "mcpServers": {
    "evilwaf": {
      "command": "/path/to/.venv/bin/python3",
      "args": ["-m", "core.mcp_server"],
      "cwd": "/path/to/evilwaf",
      "env": {
        "EVILWAF_MCP_ALLOWED_TARGETS": "app.example.com,*.staging.example.com"
      }
    }
  }
}
```

Point `command` at the virtualenv's interpreter or script rather than a bare
`python3`, so the server gets the environment its dependencies are installed
in. The proxy, detector and recon tools import those lazily on first use.

### Packaging note: top-level package names

The distribution installs `core` and `chemistry` as **bare top-level
packages**, because that is how they are laid out in the repository. Both are
generic enough to collide with another distribution that ships the same name,
so this project is deliberately **not published to any index** as it stands.

Installing it into a dedicated virtualenv, as above, is safe and supported —
the collision only matters in a shared environment. Moving the modules under
an `evilwaf.` namespace is the prerequisite for publishing; it touches every
import in the codebase and every test, so it is tracked separately rather
than folded into the packaging change.

## Sessions

`proxy_start` returns a `session_id` and up to **4** proxies can run at once,
which is what makes side-by-side work possible: comparing two WAF
configurations, or testing one target through the CDN and another
direct-to-origin, at the same time.

```
proxy_start  target=https://a.example  listen_port=0   -> session_id "s1"
proxy_start  target=https://b.example  listen_port=0   -> session_id "s2"
```

Use `listen_port: 0` for concurrent sessions so the OS assigns each a free
port. The default port is fixed, so a second start on the default still fails
— as an explicit port clash, which is the accidental-double-start case worth
catching.

`proxy_list_sessions` reports every open session with its id, target, listen
address and uptime.

### When `session_id` is optional

Every per-session tool — `proxy_stop`, `proxy_status`, `proxy_get_records`,
`proxy_get_metrics`, `proxy_clear_records`, `proxy_export_ca` — takes an
optional `session_id`:

- **exactly one session open** — omit it; this is what keeps single-session
  use and existing registrations working unchanged
- **several open** — pass it. An omitted id is an **error**, not a guess at
  which proxy you meant
- **unknown id** — the error lists the open session ids

`proxy_stop` also takes `all: true` to stop every session at once. Sessions
are closed when the stdio loop ends, so a disconnecting client cannot leave
listeners bound.

A session whose listener has died is reaped, so it does not keep occupying a
slot against the cap.

## Transports

### stdio (default)

Unchanged, and still the default. A client launches the server as a
subprocess and speaks newline-delimited JSON-RPC over the pipes.

```
python3 -m core.mcp_server
```

### Streamable HTTP

For a networked client, or one shared between clients:

```
python3 -m core.mcp_server --transport http --host 127.0.0.1 --port 8765
```

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/mcp` | One JSON-RPC request, one JSON response. A notification returns `202` with no body. `initialize` returns an `Mcp-Session-Id` header. |
| `GET` | `/mcp` | SSE stream of server-initiated notifications, including `origin_hunt` progress. Requires `Accept: text/event-stream`. |
| `DELETE` | `/mcp` | End the owning session: close its proxy sessions and release the server. |

**Single-owner semantics.** One server instance holds one set of proxy
sessions and hunts, so exactly one client owns it at a time.

- `initialize` claims the server and returns an unguessable `Mcp-Session-Id`.
  Every later `POST`, `GET` and `DELETE` must send it: `400` if missing, `404`
  if unknown or expired.
- A second client's `initialize` gets `409` while the owner is live. It cannot
  read the owner's notifications or delete its session.
- An owner that sends nothing and holds no open stream for 30 minutes is
  evicted; its proxies and hunts are closed and the server can be claimed
  again. `DELETE` releases it immediately.
- The bearer token still gates every request; the session id is an additional
  ownership check, not a replacement.

`EvilWAFMCPServer.handle_message` is reused unchanged — it was already
transport-free — so the tool, resource and prompt surface is identical on
both transports.

### Security

**An HTTP-reachable EvilWAF is an HTTP-reachable scanner.** The listener is
closed by default in three independent ways:

1. **Loopback only.** A non-loopback bind is refused outright; `--allow-remote`
   is required and never implied. Binding one logs a warning naming the risk.
2. **Bearer token always.** Every request on every method needs
   `Authorization: Bearer <token>`, compared in constant time. The token comes
   from `--token` or `EVILWAF_MCP_TOKEN`, and is generated if neither is set.
   It is printed to **stderr**, never stdout — stdout is a protocol stream for
   the stdio transport.
3. **Origin validation.** With no `--allowed-origin` set, only loopback origins
   are accepted, which is what blocks a page on another site from driving the
   scanner through a loopback port it is permitted to reach. Setting any
   `--allowed-origin` replaces that default rather than adding to it.

The `core/mcp_scope.py` allowlist still applies per call and is **not
reachable from the wire**: no request can widen it.

```
$ python3 -m core.mcp_server --transport http --host 0.0.0.0
evilwaf-mcp: refusing to bind '0.0.0.0': an HTTP-reachable EvilWAF is an
HTTP-reachable scanner. Pass --allow-remote to override, and only behind
your own authentication.
$ echo $?
2
```

There is no TLS here. Run it behind a reverse proxy that terminates TLS if it
must be reachable off the host, and treat the token as a credential.

## The bypass loop

`proxy_get_records` observes traffic but cannot originate it, so probing a
WAF meant driving an external HTTP client through the proxy. `request_send`
closes that loop:

```
request_send  target=app.example  path="/search?q=' OR '1'='1"
  -> status_code 403, record.blocked true

request_send  target=app.example  method=POST  body="id=1 OR 1=1"
  -> status_code 200, record.passed true
```

The request goes **through the session's proxy listener**, not straight out,
so it traverses the full interception path and is scored and recorded exactly
like external traffic. `record` therefore has the same shape as a
`proxy_get_records` entry.

A `403` is a **verdict, not a failure**: it arrives as a scored record with
`transport_error: null`. Redirects are surfaced rather than followed, since
some deployments answer a block with a redirect to a challenge page.

### Payload encoding

Payloads routinely contain spaces, quotes and angle brackets — exactly what
WAF rules match on — and an unencoded space makes a request unsendable rather
than blocked. `path` is percent-encoded for the request line, idempotently, so
already-escaped input survives. Traversal payloads such as
`/../../etc/passwd` are sent verbatim rather than normalised away, since
normalising would silently defeat the test. Send a literal percent as `%25`.

`path` must be a path, not an absolute URL — the host comes from `target` so
it can be scope-checked.

### `request_replay`

Replays a captured request with optional overrides, returning both the
original and the new record so verdicts can be compared:

```
request_replay  record_index=3  path="/login"
  -> original.blocked true, record.blocked false
```

`record_index` defaults to `-1`, the most recent. Hop-by-hop and length
headers (`Content-Length`, `Transfer-Encoding`, `Connection`, `Host`) are not
copied from the capture, because the client recomputes them and copying
produces malformed traffic. The origin is rebuilt from the record's host,
port **and** scheme, so a replay reaches the port it was captured on.

**The replayed host is re-checked against the current scope.** A record
captured before the scope was narrowed is not replayable outside it.

### `technique_list`

Enumerates the traffic-shaping techniques this build implements, with the
rate limit. These are **transport-layer** only — `tcp_fp`, `tls_fp`,
`ip_rotation`, `h2` — the names the interceptor records in
`technique_applied`. There is no payload-mutation engine in this build, so no
such technique names are offered; compose payload variants in the
`request_send` path or body and read the verdict back.

### Rate limit

`request_send` and `request_replay` share a budget of **30 requests per 60
seconds, per proxy session**, so a model looping on payload variants cannot
mount a flood against an in-scope host by accident. Each response reports
`requests_remaining_in_window`; exceeding it is an error naming the retry
delay. Concurrent sessions have independent budgets.

## Long-running hunts

`origin_hunt` drives ten scanners with a 90s default timeout each, so a full
run can outlast a client's tool timeout. Three mechanisms address that; they
compose, so pick what your client needs.

### Progress notifications

Both hunt entry points emit `notifications/progress` as each scanner settles,
including the ones that time out or fail — a stalled scanner is exactly what
you want reported. Pass `progressToken` and it is echoed back per the spec;
without one, the notification still carries `progress`/`total`.

```
[1/10] DNSMisconfigurationScanner: ok (0 result(s))
[2/10] CloudProviderLeakScanner: ok (0 result(s))
...
```

### `deadline` — partial results instead of nothing

```
origin_hunt  target=app.example  deadline=30
```

On expiry the candidates already correlated are returned with
`partial: true` and a `partial_reason` naming how many scanners had settled,
rather than raising and discarding them. `deadline: 0` (the default) waits
for every scanner, so existing calls are unchanged.

### `origin_hunt_start` — poll instead of blocking

For clients whose tool timeout is shorter than any useful run:

```
origin_hunt_start   target=app.example        -> hunt_id "h1"
origin_hunt_status  hunt_id=h1                -> state, progress, candidates so far
origin_hunt_list                              -> every hunt and its state
```

`origin_hunt_status` reads the **live** report, which accumulates as scanners
settle, so a mid-run poll returns real candidates rather than nothing. It is
marked `partial: true` while `state` is `running`, and `partial: false` once
`complete`. A hunt that raised reports `state: failed` with the error.

Up to **4 hunts run concurrently**. The cap counts *running* hunts only;
finished ones stay addressable so their results remain readable, bounded so a
long-lived server does not accumulate every report it ever produced.

## Resources

Capture artifacts are exposed as MCP resources, so a client can read them
directly instead of calling a tool and parsing its result.

| URI | Content | Needs a proxy session |
| --- | --- | --- |
| `evilwaf://scope` | The active authorization scope, as JSON | no |
| `evilwaf://ca/certificate` | PEM for the generated MITM CA | yes |
| `evilwaf://records/{index}` | One captured record, 0-based, oldest first | yes |
| `evilwaf://spool/{limit}` | Up to `limit` records read back from the JSONL spool | yes |

Each per-session URI also has a session-qualified form:

```
evilwaf://sessions/{session_id}/ca/certificate
evilwaf://sessions/{session_id}/records/{index}
evilwaf://sessions/{session_id}/spool/{limit}
```

`resources/list` lists the short form while exactly one session is open, and
the qualified form once several are — so a **listed** URI is never ambiguous.
Reading a short URI with several sessions open is the same error as omitting
`session_id` on a tool.

`resources/list` reports what is readable *now* — the scope always, plus the
CA and one entry per buffered record once a session is running — rather than
advertising URIs that would immediately fail. The two parameterized forms are
also published through `resources/templates/list`.

`evilwaf://scope` is deliberately readable when **no** scope is configured,
since that is exactly the condition a client needs to discover.

### Scope applies to reads too

A record's host is re-checked against the current scope when it is read.
`proxy_start` already gates the target, so a buffered record is in scope by
construction — this matters when the scope is **narrowed after capture**.
Stale records for a host that is no longer authorized are refused rather than
remaining readable because they were collected earlier.

## Prompts

The flow below is also available as MCP prompts, so a client can start from a
known-good sequence instead of re-deriving it.

| Prompt | Argument | Purpose |
| --- | --- | --- |
| `waf_bypass_assessment` | `target` | Fingerprint the WAF, run traffic, report pass/block verdicts |
| `origin_discovery` | `target` | Hunt the origin, then confirm a candidate via `override_ip` |
| `rate_limit_evasion` | `target` | Observe rate limiting and rotate when blocks appear |

Every prompt opens with an `AUTHORIZATION:` line naming the active scope, so
scope is in context before any tool runs. With no scope configured, that line
instead tells the model to stop and ask the operator, and not to work around
it.

## Tools

| Tool | Network | Purpose |
| --- | --- | --- |
| `scope_describe` | no | Report the authorization scope; optionally test one target against it. |
| `proxy_start` | yes | Start the intercepting proxy, return its listen address. One session at a time. |
| `proxy_stop` | no | Stop the session and release the socket. |
| `proxy_status` | no | Running state, listen address, HTTPS interception counters. |
| `proxy_get_records` | no | Captured request/response records with pass/block verdicts. |
| `proxy_get_metrics` | no | Uptime, totals, pass/block rates, spool state. |
| `proxy_clear_records` | no | Drop in-memory records between test phases. |
| `proxy_export_ca` | no | Write the MITM CA so the client under test can trust it. |
| `waf_detect` | yes | Fingerprint the WAF from one HTTP response. |
| `waf_list_signatures` | no | List or describe known WAF signatures. |
| `origin_hunt` | yes | Run all origin-IP scanners and rank candidates. Fans out many requests; can exceed a minute. |
| `rotation_status` | yes | Tor reachability, TLS and TCP profile state. |
| `rotation_rotate` | yes | Rotate the Tor circuit, TLS fingerprint or TCP options profile. |

Each tool carries MCP `annotations` (`readOnlyHint`, `destructiveHint`,
`openWorldHint`) so clients can gate the mutating and outbound ones.

### Ephemeral proxy ports

`proxy_start` accepts `listen_port: 0` to let the OS choose a free port; the
returned `listen_address` reports the port actually bound. Prefer this over a
fixed port when several sessions or test runs may overlap.

## Typical Flow

1. `scope_describe` — confirm what is in scope before anything else.
2. `waf_detect` — identify the WAF in front of the target.
3. `proxy_start` with `listen_port: 0` — note the `listen_address`.
4. `proxy_export_ca` and trust the CA if the client under test uses HTTPS.
5. Drive the tool under test through the proxy.
6. `proxy_get_records` / `proxy_get_metrics` — read the pass/block picture.
7. `rotation_rotate` if the WAF starts rate-limiting.
8. `proxy_stop`.

## Architecture Notes

- `EvilWAFMCPServer.handle_message(dict) -> Optional[dict]` is transport-free,
  which is what makes the server unit-testable without pipes. `serve()` is the
  only part that touches stdio.
- Heavy subsystems (`requests`, `chemistry.*`, `core.interceptor`) are imported
  inside tool implementations, so a missing optional dependency degrades one
  tool instead of preventing the server from starting.
- The proxy session is a single guarded instance; `proxy_start` refuses while
  one is running rather than silently leaking a listener.
- Tool failures are returned as MCP tool errors (`isError: true`) with the
  message in `structuredContent.error`; protocol-level faults use JSON-RPC
  error objects.

## Tests

```bash
python3 -m unittest tests.test_mcp_scope tests.test_mcp_server -v
```

Both modules are held at 100% statement coverage by the main CI gate.
