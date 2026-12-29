package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	defaultConcurrency   = 200
	defaultTimeout       = 8 * time.Second
	baselineTimeout      = 5 * time.Second
	defaultTargets       = "https://cp.cloudflare.com/generate_204,https://clients3.google.com/generate_204"
	defaultExitIPTargets = "https://api64.ipify.org,https://icanhazip.com"
	defaultGeoEndpoint   = "https://ipwho.is"
	geoLookupTimeout     = 5 * time.Second
	geoMaxConcurrency    = 16
	maxInputLine         = 1 << 20
	maxResponseBody      = 4096
	maxGeoBody           = 64 << 10
	maxHeaderBytes       = 64 << 10
	unlimitedRead        = int64(1 << 62)
	userAgent            = "proxy-checker/1.0"
)

var (
	exitIPTargetSpec = defaultExitIPTargets
	geoEndpoint      = defaultGeoEndpoint
)

const (
	cOK           = "ok"
	cTimeout      = "timeout"
	cRefused      = "refused"
	cUnreachable  = "unreachable"
	cDNS          = "dns_error"
	cAuthRequired = "auth_required"
	cAuthFailed   = "auth_failed"
	cForbidden    = "forbidden"
	cProxyTLS     = "proxy_tls_error"
	cProtocol     = "protocol_error"
	cProxyError   = "proxy_error"
	cTargetError  = "target_error"
	cInvalid      = "invalid"
	cCanceled     = "canceled"
	cError        = "error"
)

type options struct {
	inputPath, outputPath, format string
	concurrency                   int
	timeout                       time.Duration
	targets                       []*target
	insecure, baseline, dedupe    bool
	progress, geo                 bool
}

func parseFlags(args []string, stderr io.Writer) (options, int) {
	var opts options
	var targetSpec, input, output string
	fs := flag.NewFlagSet("proxy-checker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fail := func(format string, a ...any) (options, int) {
		errorf(stderr, format, a...)
		return opts, 2
	}

	fs.StringVar(&input, "f", "", "input file, one proxy per line (\"-\" for stdin)")
	fs.StringVar(&input, "file", "", "alias for -f")
	fs.StringVar(&output, "o", "", "output file (default stdout, \"-\" for stdout)")
	fs.StringVar(&output, "output", "", "alias for -o")
	fs.StringVar(&opts.format, "format", "text", "output format: text, jsonl, or csv")
	fs.IntVar(&opts.concurrency, "c", defaultConcurrency, "maximum concurrent proxy checks")
	fs.IntVar(&opts.concurrency, "concurrency", defaultConcurrency, "maximum concurrent proxy checks")
	fs.DurationVar(&opts.timeout, "timeout", defaultTimeout, "overall timeout per proxy")
	fs.StringVar(&targetSpec, "targets", defaultTargets, "comma-separated http/https validation URLs (HTTP 204, or HTTP 200 returning client IP)")
	fs.BoolVar(&opts.insecure, "insecure-tls", false, "skip TLS certificate verification for proxies, targets, and geo lookups")
	fs.BoolVar(&opts.baseline, "baseline", true, "probe targets directly first and skip unreachable ones")
	fs.BoolVar(&opts.dedupe, "dedupe", true, "skip duplicate proxy entries")
	fs.BoolVar(&opts.progress, "progress", false, "show live progress on stderr")
	fs.BoolVar(&opts.geo, "geo", false, "look up exit IP country, ASN, and ASN-based IP type (ipwho.is; up to 1000/day)")

	fs.Usage = func() { usage(stderr, fs) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, 0
		}
		return opts, 2
	}
	if fs.NArg() > 1 {
		return fail("expected at most one input file argument")
	}
	if fs.NArg() == 1 {
		if input != "" {
			return fail("specify the input file either with -f or as an argument, not both")
		}
		input = fs.Arg(0)
	}
	if input == "" {
		errorf(stderr, "an input file is required")
		fs.Usage()
		return opts, 2
	}
	if opts.concurrency < 1 {
		return fail("-concurrency must be at least 1")
	}
	if opts.timeout <= 0 {
		return fail("-timeout must be greater than zero")
	}
	opts.format = strings.ToLower(strings.TrimSpace(opts.format))
	switch opts.format {
	case "text", "jsonl", "csv":
	default:
		return fail("unsupported format %q (use text, jsonl, or csv)", opts.format)
	}
	targets, err := parseTargets(targetSpec)
	if err != nil {
		return fail("invalid -targets: %v", err)
	}
	opts.inputPath, opts.outputPath, opts.targets = input, output, targets
	return opts, -1
}

func errorf(w io.Writer, format string, a ...any) {
	fmt.Fprintf(w, "proxy-checker: "+format+"\n", a...)
}

func usage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprint(w, `Usage:
  proxy-checker [flags] <input.txt>
  cat proxies.txt | proxy-checker -f -

Input (one per line, blank lines and # comments ignored):
  [scheme://][user:pass@]host:port
  Schemes: http (default), https, socks5, socks5h, socks4, socks4a

A proxy is ALIVE only when a validation target completes through a real
CONNECT/SOCKS tunnel: an HTTP 204 from the default generate_204 endpoints,
or an HTTP 200 returning a valid client IP from a custom -targets endpoint.
HTTPS targets protect against tampering. 204 targets do not report exit_ip.

With -geo, alive proxies are enriched with the exit IP's country, city, ASN,
organization, and an ASN-based ip_type: hosting -> datacenter, isp ->
residential (business, education, and government are also reported). The free
ipwho.is endpoint allows up to 1000 lookups/day per client IP and receives the
proxy exit IP. If a validation target returns 204, an extra request through the
proxy resolves the exit IP before the lookup.

Examples:
  proxy-checker -c 300 -timeout 8s proxies.txt
  proxy-checker -geo -format jsonl -o results.jsonl proxies.txt
  proxy-checker -format csv -o results.csv proxies.txt

Flags:
`)
	fs.PrintDefaults()
}
