# proxy-checker

A fast, concurrent proxy checker written in Go using only the standard library.
It validates proxies by sending a real request through each tunnel to a
validation endpoint, and streams results as `text`, `jsonl`, or `csv`.
Optional `-geo` enrichment adds exit IP country, city, ASN, organization, and
ASN-based IP type.

## Build and run

Requires Go 1.27.5+ and no external dependencies:

```bash
go build -o proxy-checker .
./proxy-checker proxies.txt
cat proxies.txt | ./proxy-checker -f - -format jsonl
./proxy-checker -geo -format csv -c 300 -timeout 10s -o results.csv proxies.txt
```

Results go to stdout (or `-o`) in completion order; use the `line` field to map
them back to input lines. The summary goes to stderr.

## Input format

One entry per line. Whitespace is trimmed, UTF-8 BOM is ignored, and blank lines
or lines starting with `#` are skipped. Inline comments are not supported.
Maximum line length is 1 MiB.

```text
[scheme://][user:pass@]host:port
[scheme://]@host:port
[scheme://]user:pass@host:port
host:port
```

Scheme defaults to `http`. Available schemes:

| Scheme | Behavior |
| --- | --- |
| `http` | HTTP proxy. Uses `CONNECT` for HTTPS targets and absolute-URI forwarding for HTTP targets. Supports Basic auth. |
| `https` | TLS connection to the HTTP proxy, then identical to `http`. Supports Basic auth. |
| `socks5` | SOCKS5, resolving target hostnames locally. Supports username/password auth. |
| `socks5h` | SOCKS5 with remote DNS resolution (sends target hostname to proxy). Supports auth. |
| `socks4` | SOCKS4, resolving target hostnames locally to IPv4. Username is the SOCKS4 user ID; password unused. |
| `socks4a` | SOCKS4a with remote DNS. Username is the SOCKS4 user ID; password unused. |

Rules:

- Percent-encode special characters in credentials, e.g. `alice:p%40ss` for `p@ss`.
- Empty credentials such as `https://@203.0.113.30:8443` mean no authentication.
- IPv6 addresses use brackets: `socks5://[2001:db8::1]:1080`.
- SOCKS5 usernames/passwords are limited to 255 bytes each.
- Paths, queries, fragments, and NUL bytes are rejected.
- Output proxy addresses are canonical `scheme://host:port`; credentials are
  never printed in output, errors, or summaries.
- Duplicates (same scheme, credentials, host, port) are skipped by default and
  counted in the summary; disable with `-dedupe=false`.
- Invalid lines are emitted with condition `invalid` in text mode as
  `INVALID line=<n> error="..."`.

## Validation

A proxy is alive only when a complete request succeeds through it:

1. **Baseline probe** (`-baseline=true` by default): validation targets are
   probed directly; unreachable targets are skipped for proxy checks. If all
   fail, all configured targets are still attempted through proxies.
2. **Proxy connection**: TCP connect, TLS if scheme is `https`, then protocol
   authentication if credentials were supplied.
3. **Tunneling**: HTTP proxies use `CONNECT` for HTTPS targets and absolute-URI
   forwarding for HTTP targets; SOCKS proxies perform a SOCKS4/4a/5/5h handshake.
4. **End-to-end check**: request the validation target through the tunnel (or
   forward proxy) and verify TLS (unless `-insecure-tls`):
   - `HTTP 204 No Content` is alive (default `generate_204` targets; no `exit_ip`).
   - `HTTP 200 OK` must contain a valid client IP as plain text, JSON
     (`{"ip":"..."}` or `{"origin":"..."}`), or an `ip=<ip>` line.
   - Other statuses, invalid/oversized bodies, or TLS failures are target errors.
5. **Fallback**: target-side failures retry remaining targets within the same
   per-proxy `-timeout`. Proxy-side failures (auth, refused, protocol, etc.)
   stop immediately.

Default targets:

```text
https://cp.cloudflare.com/generate_204
https://clients3.google.com/generate_204
```

Custom targets use comma-separated HTTP/HTTPS URLs with no credentials or
fragments (`-targets https://api64.ipify.org,https://icanhazip.com`). Response
headers are limited to 64 KiB and bodies to 4 KiB.

## Flags

Standard Go `flag` syntax: flags may use `-` or `--` and precede the positional
input path. Boolean flags support `=false`.

| Flag | Default | Description |
| --- | --- | --- |
| `-f`, `-file` | required unless positional | Input file; `-` reads stdin. Cannot combine with a positional path. |
| *positional* | — | Input file path; at most one. |
| `-o`, `-output` | stdout | Output file (created/truncated); `-` or omit for stdout. Summary stays on stderr. |
| `-format` | `text` | Output format: `text`, `jsonl`, or `csv` (case-insensitive). |
| `-c`, `-concurrency` | `200` | Maximum concurrent proxy checks (`>= 1`). |
| `-timeout` | `8s` | Overall timeout per proxy, including target fallbacks (`> 0`). |
| `-targets` | `https://cp.cloudflare.com/generate_204,https://clients3.google.com/generate_204` | Comma-separated HTTP/HTTPS validation URLs returning 204 or 200 with an IP. |
| `-insecure-tls` | `false` | Skip TLS certificate verification for proxies, targets, and geo lookups. |
| `-baseline` | `true` | Probe targets directly first and skip unreachable ones. |
| `-dedupe` | `true` | Skip duplicate valid proxy entries. |
| `-progress` | `false` | Show live `checked/alive/dead/invalid` counts on stderr each second. |
| `-geo` | `false` | Enrich alive proxies using `ipwho.is` (free tier: 1000 requests/day per client IP). |
| `-h`, `-help` | — | Show usage and flags, exit 0. |

### Geo enrichment (`-geo`)

- Only alive proxies are enriched; dead/invalid results have no geo fields.
- Reuses `exit_ip` from a 200 target. If validation returned 204, extra
  requests through the proxy resolve the exit IP, trying
  `https://api64.ipify.org` then `https://icanhazip.com`; failure keeps the
  proxy alive with `geo_error`.
- Exit IP is sent directly to `https://ipwho.is` (no proxy env vars, independent
  of checked proxies; credentials are never sent). Lookups are cached and
  coalesced by IP, capped at 16 concurrent requests, and a `429` response opens a
  circuit breaker for the rest of the run.
- The extra exit-IP lookup uses its own `-timeout`; the geo API request uses
  `min(-timeout, 5s)`. With `-geo`, an alive proxy may therefore exceed
  `-timeout`.
- Fields: `country`, `country_code`, `city`, `asn` (integer), `org`, `ip_type`,
  and `geo_error` when enrichment fails.
- `ip_type` maps `connection.type`: `hosting -> datacenter`,
  `isp -> residential`, `business`/`education`/`government`/`mobile` unchanged,
  anything else -> `unknown`. It is ASN-level classification, not active
  proxy/VPN detection.
- Results are cached in memory only for the current run.

## Output formats

### Text (default)

```text
ALIVE proxy=<scheme://host:port> latency=<ms>ms [exit_ip=<ip>] [country=<name>] [country_code=<code>] [city=<city>] [ip_type=<type>] [asn=AS<number>] [org=<name>] [geo_error="..."] [target=<url>]
DEAD proxy=<scheme://host:port> condition=<condition> latency=<ms>ms [target=<url>] [error="..."]
INVALID line=<line> error="..."
```

Country, city, and org values containing spaces, quotes, backslashes, or `=`
are quoted; error and `geo_error` text is always quoted and flattened to one line.

Example summary on stderr:

```text
Summary: checked=3 alive=2 dead=1 invalid=1 duplicates=1 input_lines=11
Conditions: ok:2 timeout:1
Geo: unique=2 failed=0 cache_hits=0
Direct egress: not reported by validation targets
Elapsed: 8.2s (0.4 proxies/s)
```

Summary fields: `checked` (`alive + dead`), `invalid`, `duplicates`,
`input_lines` (all scanned lines), condition counts, geo `unique`/
`failed`/`cache_hits`, direct egress status (`skipped (-baseline=false)`, IP
list, `not reported by validation targets`, or
`unavailable (all configured targets used)`), and elapsed time/rate.
`-progress` adds live `checked=... alive=... dead=... invalid=...` lines.

### JSONL (`-format jsonl`)

One object per line. Empty fields are omitted except `line`, `alive`,
`condition`, and `latency_ms`. Fields:

`line` (1-based input line), `proxy`, `scheme`, `host`, `port`, `alive`,
`condition`, `latency_ms`, `exit_ip`, `target`, `error`, `country`,
`country_code`, `city`, `asn`, `org`, `ip_type`, `geo_error`.

```json
{"line":1,"proxy":"http://203.0.113.10:8080","scheme":"http","host":"203.0.113.10","port":8080,"alive":true,"condition":"ok","latency_ms":94,"target":"https://cp.cloudflare.com/generate_204"}
{"line":9,"alive":false,"condition":"invalid","latency_ms":0,"error":"missing port"}
```

### CSV (`-format csv`)

Header is always written, even with no data rows:

```csv
line,alive,condition,proxy,scheme,host,port,latency_ms,exit_ip,target,error,country,country_code,city,asn,org,ip_type,geo_error
```

The 7 geo columns are always present and empty when `-geo` is off or enrichment
failed.

## Conditions

| Condition | Meaning |
| --- | --- |
| `ok` | Alive: validation succeeded. |
| `timeout` | Dial, handshake, read, write, or overall per-proxy timeout. |
| `refused` | TCP connection to proxy refused. |
| `unreachable` | Network/host/interface unreachable while dialing proxy. |
| `dns_error` | Proxy hostname could not be resolved. |
| `auth_required` | Proxy requires auth but none was supplied. |
| `auth_failed` | Supplied credentials rejected. |
| `forbidden` | Proxy denied request/CONNECT (e.g. HTTP 403, SOCKS ruleset denial). |
| `proxy_tls_error` | TLS handshake with an `https` proxy failed. |
| `protocol_error` | Invalid proxy protocol/response or unsupported SOCKS feature. |
| `proxy_error` | Other proxy-level failure (unexpected CONNECT rejection, forward write failure, SOCKS general failure). |
| `target_error` | Target/validation failure (TLS, bad status, invalid/oversized body, unreachable target) or SOCKS target error; retried on next target. |
| `invalid` | Malformed input line; counted separately, `INVALID` in text mode. |
| `canceled` | Check canceled by interrupt or output failure. |
| `error` | Other unclassified failure or no target attempted. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including dead/invalid proxies and `-h`/`-help`). |
| `1` | I/O or runtime error: cannot open input/create output, write/close error, input scan error. |
| `2` | Usage error: missing input, invalid flag, conflicting/extra input, bad format/targets, concurrency `< 1`, timeout `<= 0`. |
| `130` | Interrupted by `SIGINT`/`SIGTERM`. |

## Safety and performance notes

- Input and results stream through bounded channels and a worker pool; input is
  not loaded into memory as a whole.
- Per-proxy timeout applies across all fallback targets.
- `Ctrl-C`, `SIGTERM`, and output write errors cancel in-flight network work.
- TLS verification is on by default; `-insecure-tls` should only be used in
  controlled testing.
- No environment variables are required; checks and `-geo` ignore
  `HTTP_PROXY`/`HTTPS_PROXY`.
