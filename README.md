# proxy-checker

A fast, concurrent proxy checker written in Go using only the standard library.

`proxy-checker` validates HTTP, HTTPS, SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h
proxies by sending a real request through each proxy to an HTTPS validation
endpoint. It does not mark a proxy alive just because the TCP port is open.

Results are streamed as `text`, `jsonl`, or `csv`. Optional `-geo` enrichment
reports the proxy exit IP's country, city, ASN, organization, and ASN-based IP
type (residential, datacenter, business, etc.).

---

## Requirements and build

- Go 1.27.5 or newer (as declared in `go.mod`)
- No external dependencies

Build the binary:

```bash
go build -o proxy-checker .
```

Run the built binary:

```bash
./proxy-checker proxies.txt
```

---

## Quick start

```bash
# Check a file of proxies with text output
./proxy-checker proxies.txt

# Read proxies from stdin
cat proxies.txt | ./proxy-checker -f -

# Save JSONL results to a file; summary still goes to stderr
./proxy-checker -format jsonl -o results.jsonl proxies.txt

# Add country/ASN/IP-type enrichment
./proxy-checker -geo -format jsonl -o results.jsonl proxies.txt

# CSV output with increased concurrency
./proxy-checker -format csv -c 300 -timeout 10s -o results.csv proxies.txt
```

Results are written to stdout (or `-o`) in **completion order**, not input
order. Use the `line` field to map each result back to its input line. The
summary is always written to stderr.

---

## Input format

Input is read one entry per line. Leading/trailing whitespace is trimmed, a
UTF-8 BOM is ignored, and blank lines and lines starting with `#` are skipped.
Inline comments are not supported.

Accepted forms:

```text
[scheme://][user:pass@]host:port
[scheme://]@host:port
[scheme://]user:pass@host:port
host:port
```

If the scheme is omitted, `http` is used.

### Supported schemes

| Scheme | Description |
| --- | --- |
| `http` | HTTP proxy. Uses HTTP `CONNECT` for HTTPS targets and absolute-URI forwarding for plain HTTP targets. Supports Basic proxy authentication. Default scheme. |
| `https` | TLS connection to the HTTP proxy, then the same behavior as `http`. Supports Basic proxy authentication. |
| `socks5` | SOCKS5 proxy. Resolves target hostnames locally. Supports username/password authentication. |
| `socks5h` | SOCKS5 proxy with remote DNS resolution (target hostname is sent to the proxy). Supports username/password authentication. |
| `socks4` | SOCKS4 proxy. Resolves target hostnames locally to IPv4. The username is sent as the SOCKS4 user ID; password is not used. |
| `socks4a` | SOCKS4a proxy with remote DNS resolution. The username is sent as the SOCKS4 user ID; password is not used. |

### Credentials and IPv6

- Percent-encode special characters in usernames and passwords.
  Example: `http://alice:p%40ss@203.0.113.10:8080` means username `alice`,
  password `p@ss`.
- Empty credentials such as `https://@203.0.113.30:8443` are accepted and
  treated as no authentication.
- IPv6 addresses must use brackets: `socks5://[2001:db8::1]:1080`.
- SOCKS5 usernames and passwords must be at most 255 bytes each.
- Paths, queries, fragments, and NUL bytes are rejected.
- Credentials are never printed in output, errors, or summaries. Output proxy
  addresses are canonicalized to `scheme://host:port`.

### Example input file

```text
# HTTP proxy, no authentication
http://203.0.113.10:8080

# Scheme omitted; defaults to http://
198.51.100.40:3128

# SOCKS5 with credentials
socks5://alice:s3cr3t@203.0.113.20:1080

# SOCKS5 with remote DNS and URL-encoded password
socks5h://alice:p%40ss@203.0.113.21:1080

# HTTPS proxy with empty credentials
https://@203.0.113.30:8443

# SOCKS4 and SOCKS4a
socks4://203.0.113.40:4145
socks4a://203.0.113.41:4145

# IPv6 proxy
socks5://[2001:db8::1]:1080

# Duplicates are skipped by default
http://203.0.113.10:8080

# Invalid lines are reported with condition "invalid"
not-a-proxy
```

Maximum input line length is 1 MiB.

Duplicates are detected by scheme, credentials, host, and port. They are
skipped by default and counted in the summary; use `-dedupe=false` to check
every valid entry.

---

## How proxy liveness is verified

A proxy is considered alive only when a complete request succeeds through it.

1. **Baseline probe (enabled by default):** before checking proxies, the
   configured validation targets are probed directly to identify which are
   reachable. Unreachable targets are skipped for proxy checks. If every target
   is unreachable, all configured targets are still attempted through proxies.
2. **Proxy connection:** opens a TCP connection to the proxy, performs TLS if
   the proxy scheme is `https`, and authenticates if credentials are present.
3. **Tunneling:** performs HTTP `CONNECT` for HTTPS targets (HTTP/HTTPS proxy)
   or a SOCKS4/4a/5/5h handshake.
4. **End-to-end validation:** sends an HTTP request to the validation target
   through the tunnel, validates TLS certificates (unless `-insecure-tls` is
   set), and verifies the response:
   - `HTTP 204 No Content` counts as alive. This is what the default
     connectivity endpoints return; no `exit_ip` is available from them.
   - `HTTP 200 OK` must contain a valid client IP in the response body.
     Supported formats:
     - Plain text: `198.51.100.7`
     - JSON: `{"ip":"198.51.100.7"}` or `{"origin":"198.51.100.7, 10.0.0.1"}`
     - An `ip=198.51.100.7` line (for example, a Cloudflare trace response)
   - Any other status, missing IP, invalid body, or oversized response is a
     target failure.
5. **Fallback:** target-side failures are retried on the remaining validation
   targets within the same overall per-proxy `-timeout`. Proxy-side failures
   (authentication, refused, protocol errors, etc.) stop immediately.

### Default validation targets

```text
https://cp.cloudflare.com/generate_204
https://clients3.google.com/generate_204
```

Both return `HTTP 204` and are tried in order: Cloudflare first, then Google.

### Custom validation targets

Use `-targets` with a comma-separated list of HTTP or HTTPS URLs:

```bash
./proxy-checker -targets https://api64.ipify.org,https://icanhazip.com proxies.txt
```

- At least one URL is required.
- URLs must use `http` or `https`.
- Credentials and fragments in target URLs are rejected.
- HTTPS targets protect traffic and certificates against tampering; prefer HTTPS.
- Response body reads are capped at 4 KiB and headers at 64 KiB.
- If a 200 target returns an IP, it is reported as `exit_ip`.
- For 204 targets, `exit_ip` is empty unless `-geo` is enabled.

---

## Flags

All flags use standard Go `flag` syntax. Flags may be written with `-` or `--`
and must appear before the positional input path. Boolean flags can be disabled
with `=false`, for example `-baseline=false`.

| Flag | Type | Default | Description |
| --- | --- | --- | --- |
| `-f`, `-file` | string | *(required unless positional)* | Input file path. Use `-` to read from stdin. Cannot be combined with a positional input path. |
| *(positional argument)* | string | — | Input file path; alternative to `-f`. At most one is allowed. |
| `-o`, `-output` | string | stdout | Output file path. Creates/truncates the file. Use `-` or omit for stdout. Summary still goes to stderr. |
| `-format` | string | `text` | Output format: `text`, `jsonl`, or `csv` (case-insensitive). |
| `-c`, `-concurrency` | int | `200` | Maximum number of concurrent proxy checks. Must be at least `1`. |
| `-timeout` | duration | `8s` | Overall timeout per proxy, including all target fallbacks. Uses Go duration syntax (`500ms`, `8s`, `2m`). Must be greater than zero. With `-geo`, the extra exit-IP lookup has its own timeout (see below). |
| `-targets` | string | `https://cp.cloudflare.com/generate_204,https://clients3.google.com/generate_204` | Comma-separated HTTP/HTTPS validation URLs. Each must return HTTP 204 or HTTP 200 containing an IP. |
| `-insecure-tls` | bool | `false` | Skip TLS certificate verification for proxies, validation targets, and `-geo` API lookups. Insecure; use only when necessary. |
| `-baseline` | bool | `true` | Probe validation targets directly first and skip unreachable ones. Set `-baseline=false` to skip the direct probe. |
| `-dedupe` | bool | `true` | Skip duplicate valid proxy entries. Set `-dedupe=false` to check all entries. |
| `-progress` | bool | `false` | Print live progress (`checked`, `alive`, `dead`, `invalid`) to stderr once per second. |
| `-geo` | bool | `false` | Enrich alive proxies with exit IP country, city, ASN, organization, and ASN-based `ip_type`. Uses `ipwho.is` (no API key, 1,000 requests/day per client IP). |
| `-h`, `-help` | — | — | Show usage and all flags, then exit with code 0. |

### Geo enrichment (`-geo`)

When `-geo` is enabled:

- Only alive proxies are enriched; dead and invalid entries have no geo fields.
- If a validation target already returned `exit_ip`, that IP is reused.
- If the validation target returned 204 (no IP), one extra request through the
  proxy resolves the exit IP using:
  `https://api64.ipify.org` then `https://icanhazip.com`.
  If this lookup fails, the proxy remains alive and `geo_error` explains why.
- The exit IP is sent directly to `https://ipwho.is` from the local machine.
  Geo API requests ignore proxy environment variables and are independent of
  the checked proxies. Proxy credentials are never sent to the geo API.
- Lookups are cached per run by exit IP, duplicate concurrent lookups are
  coalesced, at most 16 geo API requests run at once, and a `429` response opens
  a circuit breaker for the rest of the run to avoid hammering the API.
- `-timeout` applies separately to the extra exit-IP lookup when the validation
  target returned 204, and the geo API lookup itself is capped at
  `min(-timeout, 5s)`. With `-geo`, an alive proxy can therefore take slightly
  longer than `-timeout` overall (validation plus enrichment).

Fields added:

| Field | Description |
| --- | --- |
| `country` | Country name, e.g. `Indonesia`. |
| `country_code` | ISO 3166-1 alpha-2 code, e.g. `ID`. |
| `city` | City name reported for the exit IP. |
| `asn` | Autonomous system number as an integer, e.g. `7713`. |
| `org` | Organization or ISP name for the ASN. |
| `ip_type` | ASN-based classification (see below). |
| `geo_error` | Geo lookup failure message; present only when enrichment failed. |

`ip_type` mapping from `ipwho.is` connection type:

| `connection.type` | `ip_type` |
| --- | --- |
| `hosting` | `datacenter` |
| `isp` | `residential` |
| `business` | `business` |
| `education` | `education` |
| `government` | `government` |
| `mobile` | `mobile` |
| anything else / empty | `unknown` |

`ip_type` is an ASN-level classification, not active proxy/VPN detection. An
ISP ASN may serve both residential and business customers.

The free `ipwho.is` endpoint is limited to 1,000 requests per day per client IP.
Results are cached only in memory for the current run.

---

## Output formats

### Text (default)

Successful proxies:

```text
ALIVE proxy=<scheme://host:port> latency=<milliseconds>ms [exit_ip=<ip>] [country=<name>] [country_code=<code>] [city=<city>] [ip_type=<type>] [asn=AS<number>] [org=<name>] [geo_error="..."] [target=<url>]
```

Failed proxies:

```text
DEAD proxy=<scheme://host:port> condition=<condition> latency=<milliseconds>ms [target=<url>] [error="..."]
```

Invalid input lines:

```text
INVALID line=<line number> error="..."
```

Values containing spaces, quotes, backslashes, or `=` are quoted. Error text is
always quoted and flattened to a single line.

Example (basic run, default targets, no `-geo`):

```text
ALIVE proxy=http://203.0.113.10:8080 latency=94ms target=https://cp.cloudflare.com/generate_204
DEAD proxy=https://203.0.113.30:8443 condition=proxy_error latency=42ms target=https://cp.cloudflare.com/generate_204 error="proxy CONNECT rejected: 407 Proxy Authentication Required"
INVALID line=4 error="missing port"
```

Example with `-geo`:

```text
ALIVE proxy=http://203.0.113.10:8080 latency=94ms exit_ip=198.51.100.7 country=Indonesia country_code=ID city=Tangerang ip_type=residential asn=AS7713 org="Telekomunikasi Indonesia PT" target=https://cp.cloudflare.com/generate_204
ALIVE proxy=socks5://203.0.113.20:1080 latency=142ms exit_ip=198.51.100.8 country="United States" country_code=US city=Ashburn ip_type=datacenter asn=AS15169 org="Google LLC" target=https://cp.cloudflare.com/generate_204
DEAD proxy=https://203.0.113.30:8443 condition=timeout latency=8001ms target=https://cp.cloudflare.com/generate_204 error="proxy CONNECT response: ... i/o timeout"
INVALID line=9 error="missing port"
```

Example summary on stderr for the `-geo` run:

```text
Summary: checked=3 alive=2 dead=1 invalid=1 duplicates=1 input_lines=11
Conditions: ok:2 timeout:1
Geo: unique=2 failed=0 cache_hits=0
Direct egress: not reported by validation targets
Elapsed: 8.2s (0.4 proxies/s)
```

Summary lines explained:

- `checked`: valid proxies actually checked (`alive + dead`).
- `alive`: proxies that passed end-to-end validation.
- `dead`: valid proxies that failed validation.
- `invalid`: malformed input lines.
- `duplicates`: duplicate valid lines skipped when deduplication is enabled.
- `input_lines`: all physical lines scanned, including blank, comment, and
  duplicate lines.
- `Conditions`: counts by failure/result condition. `invalid` entries are
  counted only in the `invalid` field, not in `Conditions`.
- `Geo`: only shown with `-geo`. `unique` is unique exit IP lookups attempted,
  `failed` is failed lookups, and `cache_hits` is results reused from the cache
  or coalesced in-flight lookups.
- `Direct egress`:
  - `skipped (-baseline=false)` when baseline probing is disabled.
  - An IP list when healthy IP-returning targets reported the direct egress IP.
  - `not reported by validation targets` when only 204 targets are healthy.
  - `unavailable (all configured targets used)` when all baseline probes fail.
- `Elapsed`: total wall time and valid proxies checked per second.

With `-progress`, stderr also receives a live line like:

```text
checked=120 alive=4 dead=116 invalid=2
```

### JSONL (`-format jsonl`)

One JSON object per line. Fields with empty values are omitted, except `line`,
`alive`, `condition`, and `latency_ms`.

| Field | Type | Description |
| --- | --- | --- |
| `line` | number | 1-based line number in the input file, including skipped lines. |
| `proxy` | string | Canonical `scheme://host:port`; omitted for invalid input. |
| `scheme` | string | Proxy scheme; omitted for invalid input. |
| `host` | string | Proxy host; omitted for invalid input. |
| `port` | number | Proxy port; omitted for invalid input. |
| `alive` | boolean | `true` only when validation succeeded. |
| `condition` | string | Result/failure condition. |
| `latency_ms` | number | Validation duration in milliseconds. |
| `exit_ip` | string | Exit IP if reported by the target or resolved for `-geo`. |
| `target` | string | Validation target used or last attempted. |
| `error` | string | Error details for dead/invalid entries. |
| `country` | string | Geo country name (`-geo`). |
| `country_code` | string | Geo ISO country code (`-geo`). |
| `city` | string | Geo city (`-geo`). |
| `asn` | number | Geo ASN integer (`-geo`). |
| `org` | string | Geo organization/ISP (`-geo`). |
| `ip_type` | string | `datacenter`, `residential`, `business`, `education`, `government`, `mobile`, or `unknown` (`-geo`). |
| `geo_error` | string | Geo enrichment error (`-geo`). |

Examples:

```json
{"line":1,"proxy":"http://203.0.113.10:8080","scheme":"http","host":"203.0.113.10","port":8080,"alive":true,"condition":"ok","latency_ms":94,"target":"https://cp.cloudflare.com/generate_204"}
{"line":2,"proxy":"socks5://203.0.113.20:1080","scheme":"socks5","host":"203.0.113.20","port":1080,"alive":true,"condition":"ok","latency_ms":142,"exit_ip":"198.51.100.7","target":"https://cp.cloudflare.com/generate_204","country":"Indonesia","country_code":"ID","city":"Tangerang","asn":7713,"org":"Telekomunikasi Indonesia PT","ip_type":"residential"}
{"line":3,"proxy":"https://203.0.113.30:8443","scheme":"https","host":"203.0.113.30","port":8443,"alive":false,"condition":"timeout","latency_ms":8001,"target":"https://cp.cloudflare.com/generate_204","error":"proxy CONNECT response: ... i/o timeout"}
{"line":9,"alive":false,"condition":"invalid","latency_ms":0,"error":"missing port"}
```

### CSV (`-format csv`)

The CSV header is always written, even if there are no data rows:

```csv
line,alive,condition,proxy,scheme,host,port,latency_ms,exit_ip,target,error,country,country_code,city,asn,org,ip_type,geo_error
```

The first 11 columns are the core fields; the 7 geo columns are always present
and are empty when `-geo` is off or enrichment failed.

Example rows:

```csv
1,true,ok,http://203.0.113.10:8080,http,203.0.113.10,8080,94,,https://cp.cloudflare.com/generate_204,,,,,,,,
2,true,ok,socks5://203.0.113.20:1080,socks5,203.0.113.20,1080,142,198.51.100.7,https://cp.cloudflare.com/generate_204,,Indonesia,ID,Tangerang,7713,Telekomunikasi Indonesia PT,residential,
3,false,timeout,https://203.0.113.30:8443,https,203.0.113.30,8443,8001,,https://cp.cloudflare.com/generate_204,"proxy CONNECT response: ... i/o timeout",,,,,,,
```

---

## Conditions

`condition` is always present in JSONL and CSV and appears in text output for
dead proxies.

| Condition | Meaning |
| --- | --- |
| `ok` | Alive: validation completed successfully. |
| `timeout` | A dial, handshake, read, or write timed out, including the overall per-proxy timeout. |
| `refused` | TCP connection to the proxy was refused. |
| `unreachable` | Network, host, or interface unreachable while dialing the proxy. |
| `dns_error` | The proxy hostname could not be resolved. |
| `auth_required` | Proxy requires authentication but no credentials were supplied. |
| `auth_failed` | Supplied credentials were rejected by the proxy. |
| `forbidden` | Proxy denied the request or `CONNECT` (for example HTTP 403 or SOCKS ruleset denial). |
| `proxy_tls_error` | TLS handshake with an `https` proxy failed. |
| `protocol_error` | Proxy spoke an invalid protocol/response or an unsupported SOCKS feature/command. |
| `proxy_error` | Proxy-level failure not covered above, such as an unexpected `CONNECT` rejection status, forward-proxy write failure, or SOCKS general failure. |
| `target_error` | Proxy tunnel succeeded but the validation target failed (TLS failure to target, bad status, invalid IP body, body too large, or target unreachable). Retryable on the next validation target. |
| `invalid` | Malformed input line. Counted separately in summary and emitted as `INVALID` in text mode. |
| `canceled` | Check was canceled because the process was interrupted or output failed. |
| `error` | Other unclassified failure, or no validation target could be attempted. |

---

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. Dead or invalid proxies do not change the exit code; check conditions/counts for results. Also returned for `-h`/`-help`. |
| `1` | I/O or runtime error: cannot open input, cannot create output, write/close error, or input scan error (for example a line over 1 MiB). |
| `2` | Usage error: missing input, invalid flag, both `-f` and positional input, more than one positional argument, unsupported format, invalid `-targets`, concurrency `< 1`, or timeout `<= 0`. |
| `130` | Interrupted by `Ctrl-C` (`SIGINT`) or `SIGTERM`. |

Service-level failures (dead proxies, target failures, geo lookup failures) do
not make the command exit non-zero.

---

## More examples

### Read from stdin and stream JSONL

```bash
cat proxies.txt | ./proxy-checker -f - -format jsonl
```

The JSONL results go to stdout; the summary goes to stderr and remains visible
on the terminal.

### Save output and summary separately

```bash
./proxy-checker -format csv -o results.csv proxies.txt 2> summary.txt
```

### Use `-geo` and show live progress

```bash
./proxy-checker -geo -progress proxies.txt
```

### Check a custom IP-returning target without geo lookup

```bash
./proxy-checker -targets https://api64.ipify.org,https://icanhazip.com proxies.txt
```

Every alive proxy reports `exit_ip`, but country and `ip_type` are only populated
when `-geo` is enabled.

### Tune concurrency and disable default behavior

```bash
# Check every entry, skip the direct target baseline probe
./proxy-checker -c 100 -timeout 5s -baseline=false -dedupe=false proxies.txt

# Disable TLS verification for self-signed test proxies/targets (insecure)
./proxy-checker -insecure-tls proxies.txt

# Restrict to specific protocols by giving explicit schemes
grep '^socks5h://' proxies.txt | ./proxy-checker -f -
```

---

## Performance and safety notes

- Requests are streamed through bounded channels and a worker pool; input is
  not loaded into memory as a whole.
- Default concurrency is 200; choose `-c` according to your file descriptor
  limit and network capacity. Geo lookups are separately capped at 16
  concurrent API requests.
- Per-proxy `-timeout` applies across all fallback targets, so a proxy cannot
  exceed its deadline by trying each target sequentially.
- Response headers are limited to 64 KiB, validation bodies to 4 KiB, and geo
  API bodies to 64 KiB.
- `Ctrl-C`, `SIGTERM`, and output write failures cancel in-flight network
  operations.
- TLS certificate verification is enabled by default. `-insecure-tls` disables
  verification and should only be used in controlled testing.
- Proxy credentials are never included in output or error messages.
- No environment variables are required. The tool does not route its checks or
  `-geo` lookups through `HTTP_PROXY`/`HTTPS_PROXY` environment proxies.
