// Command proxy-checker validates HTTP(S) and SOCKS proxies concurrently.
//
// It sends a real request to a validation endpoint through every proxy and
// only considers a proxy alive when the request completes end-to-end (HTTP 204
// on the default connectivity endpoints, or a valid client IP from a custom
// IP-returning endpoint). The implementation uses only the Go standard library.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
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

// Overridable in tests.
var (
	exitIPTargetSpec = defaultExitIPTargets
	geoEndpoint      = defaultGeoEndpoint
)

var errHeadersTooLarge = errors.New("response headers exceed 64 KiB")

const (
	condOK           = "ok"
	condTimeout      = "timeout"
	condRefused      = "refused"
	condUnreachable  = "unreachable"
	condDNS          = "dns_error"
	condAuthRequired = "auth_required"
	condAuthFailed   = "auth_failed"
	condForbidden    = "forbidden"
	condProxyTLS     = "proxy_tls_error"
	condProtocol     = "protocol_error"
	condProxyError   = "proxy_error"
	condTargetError  = "target_error"
	condInvalid      = "invalid"
	condCanceled     = "canceled"
	condError        = "error"
)

// proxy is a parsed proxy endpoint. Credentials are never included in output.
type proxy struct {
	Scheme  string
	Host    string
	Port    int
	User    string
	Pass    string
	HasAuth bool
	Addr    string
}

func (p proxy) display() string {
	return p.Scheme + "://" + p.Addr
}

func (p proxy) authHeader() string {
	if !p.HasAuth {
		return ""
	}
	token := base64.StdEncoding.EncodeToString([]byte(p.User + ":" + p.Pass))
	return "Basic " + token
}

func (p proxy) dedupeKey() string {
	return p.Scheme + "\x00" + p.User + "\x00" + p.Pass + "\x00" + p.Addr
}

// target is a parsed validation endpoint. An HTTP 204 response proves
// connectivity; an HTTP 200 response must return the caller's public IP as
// plain text, JSON ({"ip":"..."} or {"origin":"..."}), or key=value text.
type target struct {
	Raw  string
	URL  *url.URL
	Host string
	Port string
	Addr string
	TLS  bool
}

type options struct {
	inputPath   string
	outputPath  string
	format      string
	concurrency int
	timeout     time.Duration
	targets     []*target
	insecure    bool
	baseline    bool
	dedupe      bool
	progress    bool
	geo         bool
}

type Result struct {
	Line        int    `json:"line"`
	Proxy       string `json:"proxy,omitempty"`
	Scheme      string `json:"scheme,omitempty"`
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	Alive       bool   `json:"alive"`
	Condition   string `json:"condition"`
	LatencyMS   int64  `json:"latency_ms"`
	ExitIP      string `json:"exit_ip,omitempty"`
	Target      string `json:"target,omitempty"`
	Error       string `json:"error,omitempty"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	City        string `json:"city,omitempty"`
	ASN         int    `json:"asn,omitempty"`
	Org         string `json:"org,omitempty"`
	IPType      string `json:"ip_type,omitempty"`
	GeoError    string `json:"geo_error,omitempty"`
}

type checkError struct {
	condition string
	message   string
	// retryable means the proxy tunnel was established but the validation
	// target failed, so another target may still validate the proxy.
	retryable bool
}

func (e *checkError) Error() string { return e.message }

func newCheckError(condition, message string, retryable bool) *checkError {
	return &checkError{condition: condition, message: message, retryable: retryable}
}

type checkOptions struct {
	targets  []*target
	insecure bool
	timeout  time.Duration
}

type baselineResult struct {
	target *target
	ok     bool
	ip     string
}

type stats struct {
	checked    int64
	alive      int64
	dead       int64
	invalid    int64
	conditions map[string]int64
}

func (s *stats) add(r Result) {
	if r.Condition == condInvalid {
		s.invalid++
		return
	}
	s.checked++
	if r.Alive {
		s.alive++
	} else {
		s.dead++
	}
	s.conditions[r.Condition]++
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, code := parseFlags(args, stderr)
	if code >= 0 {
		return code
	}

	var input io.Reader
	if opts.inputPath == "-" {
		input = stdin
	} else {
		f, err := os.Open(opts.inputPath)
		if err != nil {
			fmt.Fprintf(stderr, "proxy-checker: cannot open input: %v\n", err)
			return 1
		}
		defer f.Close()
		input = f
	}

	var out io.Writer = stdout
	var outFile *os.File
	if opts.outputPath != "" && opts.outputPath != "-" {
		f, err := os.Create(opts.outputPath)
		if err != nil {
			fmt.Fprintf(stderr, "proxy-checker: cannot create output: %v\n", err)
			return 1
		}
		outFile = f
		out = f
		defer outFile.Close()
	}

	start := time.Now()
	activeTargets := opts.targets
	var directIPs []string
	baselineHealthy := 0
	if opts.baseline {
		var healthy []*target
		healthy, directIPs = probeBaseline(ctx, opts.targets, opts.timeout, opts.insecure)
		baselineHealthy = len(healthy)
		if baselineHealthy > 0 {
			activeTargets = healthy
		}
	}
	if ctx.Err() != nil {
		return 130
	}

	var geo *geoClient
	var exitTargets []*target
	if opts.geo {
		var err error
		exitTargets, err = parseTargets(exitIPTargetSpec)
		if err != nil {
			fmt.Fprintf(stderr, "proxy-checker: invalid exit IP targets: %v\n", err)
			return 1
		}
		geoTimeout := geoLookupTimeout
		if opts.timeout < geoTimeout {
			geoTimeout = opts.timeout
		}
		geo = newGeoClient(geoEndpoint, geoTimeout, opts.insecure)
	}

	writer := newOutputWriter(opts.format, out)
	checkOpts := checkOptions{targets: activeTargets, insecure: opts.insecure, timeout: opts.timeout}
	results := make(chan Result, opts.concurrency*2)
	jobs := make(chan job, opts.concurrency*2)

	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()
	producerDone := make(chan producerSummary, 1)
	go produce(workCtx, input, jobs, opts.dedupe, producerDone)

	var wg sync.WaitGroup
	wg.Add(opts.concurrency)
	for i := 0; i < opts.concurrency; i++ {
		go func() {
			defer wg.Done()
			for j := range jobs {
				if j.invalid != nil {
					results <- *j.invalid
					continue
				}
				r := checkProxy(workCtx, j.p, checkOpts)
				r.Line = j.line
				if r.Alive && geo != nil {
					enrichResult(workCtx, j.p, &r, exitTargets, checkOpts, geo)
				}
				results <- r
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var st stats
	st.conditions = make(map[string]int64)
	var writeErr error
	var ticker *time.Ticker
	var tick <-chan time.Time
	if opts.progress {
		ticker = time.NewTicker(time.Second)
		defer ticker.Stop()
		tick = ticker.C
	}

	handle := func(r Result) {
		if writeErr != nil {
			return
		}
		if err := writer.write(r); err != nil {
			writeErr = err
			cancelWork()
			return
		}
		st.add(r)
	}

	if opts.progress {
	loop:
		for {
			select {
			case r, ok := <-results:
				if !ok {
					break loop
				}
				handle(r)
			case <-tick:
				fmt.Fprintf(stderr, "\rchecked=%d alive=%d dead=%d invalid=%d", st.checked, st.alive, st.dead, st.invalid)
			}
		}
		fmt.Fprintln(stderr)
	} else {
		for r := range results {
			handle(r)
		}
	}

	prod := <-producerDone
	if writeErr == nil {
		writeErr = writer.flush()
	}
	if writeErr != nil {
		fmt.Fprintf(stderr, "proxy-checker: output error: %v\n", writeErr)
	}
	if prod.scanErr != nil {
		fmt.Fprintf(stderr, "proxy-checker: input error: %v\n", prod.scanErr)
	}
	if outFile != nil {
		if err := outFile.Close(); err != nil && writeErr == nil {
			writeErr = err
			fmt.Fprintf(stderr, "proxy-checker: output close error: %v\n", err)
		}
	}

	elapsed := time.Since(start)
	printSummary(stderr, &st, prod, elapsed, directIPs, opts.baseline, baselineHealthy > 0, ctx.Err() != nil, geo)

	if ctx.Err() != nil {
		return 130
	}
	if prod.scanErr != nil || writeErr != nil {
		return 1
	}
	return 0
}

func parseFlags(args []string, stderr io.Writer) (options, int) {
	var opts options
	var targetSpec string
	fs := flag.NewFlagSet("proxy-checker", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var input, output string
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
		fmt.Fprintln(stderr, "proxy-checker: expected at most one input file argument")
		return opts, 2
	}
	if fs.NArg() == 1 {
		if input != "" {
			fmt.Fprintln(stderr, "proxy-checker: specify the input file either with -f or as an argument, not both")
			return opts, 2
		}
		input = fs.Arg(0)
	}
	if input == "" {
		fmt.Fprintln(stderr, "proxy-checker: an input file is required")
		fs.Usage()
		return opts, 2
	}
	if opts.concurrency < 1 {
		fmt.Fprintln(stderr, "proxy-checker: -concurrency must be at least 1")
		return opts, 2
	}
	if opts.timeout <= 0 {
		fmt.Fprintln(stderr, "proxy-checker: -timeout must be greater than zero")
		return opts, 2
	}
	opts.format = strings.ToLower(strings.TrimSpace(opts.format))
	switch opts.format {
	case "text", "jsonl", "csv":
	default:
		fmt.Fprintf(stderr, "proxy-checker: unsupported format %q (use text, jsonl, or csv)\n", opts.format)
		return opts, 2
	}
	targets, err := parseTargets(targetSpec)
	if err != nil {
		fmt.Fprintf(stderr, "proxy-checker: invalid -targets: %v\n", err)
		return opts, 2
	}
	opts.inputPath = input
	opts.outputPath = output
	opts.targets = targets
	return opts, -1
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

func parseProxyLine(line string) (proxy, error) {
	raw := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	scheme := "http"
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = strings.ToLower(raw[:i])
		rest = raw[i+3:]
	}
	switch scheme {
	case "http", "https", "socks5", "socks5h", "socks4", "socks4a":
	default:
		return proxy{}, fmt.Errorf("unsupported scheme %q", scheme)
	}
	if rest == "" {
		return proxy{}, errors.New("missing host and port")
	}

	u, err := url.Parse(scheme + "://" + rest)
	if err != nil {
		return proxy{}, errors.New(urlErrorDetail(err))
	}
	if u.Opaque != "" || u.Host == "" {
		return proxy{}, errors.New("missing host and port")
	}
	if u.Path != "" && u.Path != "/" {
		return proxy{}, errors.New("unexpected path in proxy address")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return proxy{}, errors.New("unexpected query or fragment in proxy address")
	}

	host := u.Hostname()
	portText := u.Port()
	if host == "" {
		return proxy{}, errors.New("missing host")
	}
	if portText == "" {
		return proxy{}, errors.New("missing port")
	}
	if strings.ContainsAny(host, " \t\r\n/\\") {
		return proxy{}, errors.New("invalid host")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return proxy{}, errors.New("invalid port (must be 1-65535)")
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	hasAuth := user != "" || pass != ""
	if strings.ContainsRune(host, 0) || strings.ContainsRune(user, 0) || strings.ContainsRune(pass, 0) {
		return proxy{}, errors.New("NUL bytes are not allowed in proxy addresses or credentials")
	}
	if hasAuth && (scheme == "socks5" || scheme == "socks5h") && (len(user) > 255 || len(pass) > 255) {
		return proxy{}, errors.New("SOCKS5 username and password must be at most 255 bytes each")
	}

	return proxy{
		Scheme:  scheme,
		Host:    host,
		Port:    port,
		User:    user,
		Pass:    pass,
		HasAuth: hasAuth,
		Addr:    net.JoinHostPort(host, strconv.Itoa(port)),
	}, nil
}

func urlErrorDetail(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return "malformed proxy address"
}

func parseTargets(spec string) ([]*target, error) {
	var targets []*target
	seen := make(map[string]struct{})
	for _, part := range strings.Split(spec, ",") {
		raw := strings.TrimSpace(part)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("%q: %s", raw, urlErrorDetail(err))
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("%q: scheme must be http or https", raw)
		}
		if u.User != nil {
			return nil, fmt.Errorf("%q: target URL must not contain credentials", raw)
		}
		host := u.Hostname()
		if host == "" {
			return nil, fmt.Errorf("%q: missing host", raw)
		}
		port := u.Port()
		if port == "" {
			if scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("%q: invalid port", raw)
		}
		if u.Fragment != "" {
			return nil, fmt.Errorf("%q: target URL must not contain a fragment", raw)
		}
		u.Scheme = scheme
		if _, ok := seen[u.String()]; ok {
			continue
		}
		seen[u.String()] = struct{}{}
		targets = append(targets, &target{
			Raw:  u.String(),
			URL:  u,
			Host: host,
			Port: port,
			Addr: net.JoinHostPort(host, port),
			TLS:  scheme == "https",
		})
	}
	if len(targets) == 0 {
		return nil, errors.New("at least one target URL is required")
	}
	return targets, nil
}

type job struct {
	line    int
	p       proxy
	invalid *Result
}

type producerSummary struct {
	lines      int64
	duplicates int64
	scanErr    error
}

func produce(ctx context.Context, r io.Reader, jobs chan<- job, dedupe bool, done chan<- producerSummary) {
	defer close(jobs)
	var sum producerSummary
	var seen map[string]struct{}
	if dedupe {
		seen = make(map[string]struct{})
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxInputLine)
	var lineNo int

	for sc.Scan() {
		lineNo++
		sum.lines++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := parseProxyLine(line)
		if err != nil {
			j := job{line: lineNo, invalid: &Result{Line: lineNo, Condition: condInvalid, Error: err.Error()}}
			if !sendJob(ctx, jobs, j) {
				done <- sum
				return
			}
			continue
		}
		if dedupe {
			key := p.dedupeKey()
			if _, ok := seen[key]; ok {
				sum.duplicates++
				continue
			}
			seen[key] = struct{}{}
		}
		if !sendJob(ctx, jobs, job{line: lineNo, p: p}) {
			done <- sum
			return
		}
	}
	sum.scanErr = sc.Err()
	done <- sum
}

func sendJob(ctx context.Context, jobs chan<- job, j job) bool {
	select {
	case jobs <- j:
		return true
	case <-ctx.Done():
		return false
	}
}

func checkProxy(root context.Context, p proxy, opts checkOptions) Result {
	start := time.Now()
	res := Result{
		Proxy:  p.display(),
		Scheme: p.Scheme,
		Host:   p.Host,
		Port:   p.Port,
	}
	ctx, cancel := context.WithTimeout(root, opts.timeout)
	defer cancel()

	var lastErr *checkError
	for _, t := range opts.targets {
		if root.Err() != nil {
			lastErr = newCheckError(condCanceled, "check canceled", false)
			break
		}
		ip, ce := checkViaTarget(ctx, p, t, opts.insecure)
		if ce == nil {
			res.Alive = true
			res.Condition = condOK
			res.ExitIP = ip
			res.Target = t.Raw
			res.LatencyMS = time.Since(start).Milliseconds()
			return res
		}
		res.Target = t.Raw
		if root.Err() != nil {
			lastErr = newCheckError(condCanceled, "check canceled", false)
			break
		}
		if !ce.retryable {
			lastErr = ce
			break
		}
		lastErr = ce
		if ctx.Err() != nil {
			break
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 50*time.Millisecond {
			break
		}
	}
	if lastErr == nil {
		lastErr = newCheckError(condError, "no validation targets were attempted", false)
	}
	res.Condition = lastErr.condition
	res.Error = lastErr.message
	res.LatencyMS = time.Since(start).Milliseconds()
	return res
}

func checkViaTarget(ctx context.Context, p proxy, t *target, insecure bool) (string, *checkError) {
	rawConn, ce := dialProxy(ctx, p)
	if ce != nil {
		return "", ce
	}
	defer rawConn.Close()
	setConnDeadline(rawConn, ctx)
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })
	defer stopCancel()

	conn := rawConn
	if p.Scheme == "https" {
		tc := tls.Client(rawConn, &tls.Config{
			ServerName:         p.Host,
			InsecureSkipVerify: insecure,
			NextProtos:         []string{"http/1.1"},
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			return "", proxyTLSError(err)
		}
		conn = tc
	}

	switch p.Scheme {
	case "http", "https":
		return viaHTTPProxy(ctx, conn, p, t, insecure)
	case "socks5", "socks5h":
		if ce := socks5Handshake(ctx, conn, p, t); ce != nil {
			return "", ce
		}
		return fetchThroughTunnel(ctx, conn, t, insecure)
	case "socks4", "socks4a":
		if ce := socks4Handshake(ctx, conn, p, t); ce != nil {
			return "", ce
		}
		return fetchThroughTunnel(ctx, conn, t, insecure)
	default:
		return "", newCheckError(condProtocol, "unsupported proxy scheme", false)
	}
}

func dialProxy(ctx context.Context, p proxy) (net.Conn, *checkError) {
	d := net.Dialer{KeepAlive: -1}
	conn, err := d.DialContext(ctx, "tcp", p.Addr)
	if err != nil {
		return nil, classifyDialError(err)
	}
	return conn, nil
}

func setConnDeadline(conn net.Conn, ctx context.Context) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
}

func timeoutCondition(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return condCanceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return condTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return condTimeout
	}
	return ""
}

func classifyDialError(err error) *checkError {
	if c := timeoutCondition(err); c != "" {
		return newCheckError(c, err.Error(), false)
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return newCheckError(condRefused, err.Error(), false)
	case errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.EHOSTDOWN),
		errors.Is(err, syscall.ENETDOWN):
		return newCheckError(condUnreachable, err.Error(), false)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return newCheckError(condDNS, err.Error(), false)
	}
	return newCheckError(condError, err.Error(), false)
}

func proxyTLSError(err error) *checkError {
	if c := timeoutCondition(err); c != "" {
		return newCheckError(c, "proxy TLS: "+err.Error(), false)
	}
	return newCheckError(condProxyTLS, "proxy TLS handshake failed: "+err.Error(), false)
}

func viaHTTPProxy(ctx context.Context, conn net.Conn, p proxy, t *target, insecure bool) (string, *checkError) {
	if !t.TLS {
		return httpForwardFetch(conn, p, t)
	}
	tunnel, ce := httpConnect(conn, p, t)
	if ce != nil {
		return "", ce
	}
	return fetchThroughTunnel(ctx, tunnel, t, insecure)
}

func httpConnect(conn net.Conn, p proxy, t *target) (net.Conn, *checkError) {
	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(t.Addr)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(t.Addr)
	req.WriteString("\r\nUser-Agent: ")
	req.WriteString(userAgent)
	req.WriteString("\r\nProxy-Connection: keep-alive\r\n")
	if auth := p.authHeader(); auth != "" {
		req.WriteString("Proxy-Authorization: ")
		req.WriteString(auth)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		return nil, classifyProxyIOError(err, "proxy CONNECT write")
	}

	lim := &limitedConn{Conn: conn, remaining: maxHeaderBytes}
	br := bufio.NewReaderSize(lim, 4096)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		if c := timeoutCondition(err); c != "" {
			return nil, newCheckError(c, "proxy CONNECT response: "+err.Error(), false)
		}
		return nil, newCheckError(condProtocol, "invalid HTTP proxy CONNECT response: "+err.Error(), false)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		lim.remaining = unlimitedRead
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	}

	status := resp.Status
	switch resp.StatusCode {
	case http.StatusProxyAuthRequired, http.StatusUnauthorized:
		if p.HasAuth {
			return nil, newCheckError(condAuthFailed, "proxy rejected credentials: "+status, false)
		}
		return nil, newCheckError(condAuthRequired, "proxy requires authentication: "+status, false)
	case http.StatusForbidden:
		return nil, newCheckError(condForbidden, "proxy denied CONNECT: "+status, false)
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return nil, newCheckError(condTargetError, "proxy CONNECT failed: "+status, true)
	default:
		return nil, newCheckError(condProxyError, "proxy CONNECT rejected: "+status, false)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// limitedConn bounds reads while HTTP response headers are being parsed, so a
// malicious proxy or target cannot force unbounded header allocations.
type limitedConn struct {
	net.Conn
	remaining int64
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, errHeadersTooLarge
	}
	if int64(len(p)) > c.remaining {
		p = p[:int(c.remaining)]
	}
	n, err := c.Conn.Read(p)
	c.remaining -= int64(n)
	return n, err
}

func classifyProxyIOError(err error, prefix string) *checkError {
	if c := timeoutCondition(err); c != "" {
		return newCheckError(c, prefix+": "+err.Error(), false)
	}
	return newCheckError(condProxyError, prefix+": "+err.Error(), false)
}

func classifyTunnelIOError(err error, prefix string) *checkError {
	if c := timeoutCondition(err); c != "" {
		return newCheckError(c, prefix+": "+err.Error(), false)
	}
	return newCheckError(condTargetError, prefix+": "+err.Error(), true)
}

func fetchThroughTunnel(ctx context.Context, raw net.Conn, t *target, insecure bool) (string, *checkError) {
	conn := raw
	if t.TLS {
		tc := tls.Client(raw, &tls.Config{
			ServerName:         t.Host,
			InsecureSkipVerify: insecure,
			NextProtos:         []string{"http/1.1"},
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			if c := timeoutCondition(err); c != "" {
				return "", newCheckError(c, "target TLS: "+err.Error(), false)
			}
			return "", newCheckError(condTargetError, "target TLS handshake failed: "+err.Error(), true)
		}
		conn = tc
	}
	return fetchTarget(conn, t)
}

func newTargetRequest(t *target) *http.Request {
	req := &http.Request{
		Method: http.MethodGet,
		URL:    t.URL,
		Host:   t.URL.Host,
		Header: make(http.Header, 2),
		Close:  true,
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	return req
}

func fetchTarget(conn net.Conn, t *target) (string, *checkError) {
	req := newTargetRequest(t)
	if err := req.Write(conn); err != nil {
		return "", classifyTunnelIOError(err, "write validation request")
	}
	return readTargetResponse(conn, req, nil)
}

func httpForwardFetch(conn net.Conn, p proxy, t *target) (string, *checkError) {
	req := newTargetRequest(t)
	if auth := p.authHeader(); auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	if err := req.WriteProxy(conn); err != nil {
		return "", classifyProxyIOError(err, "write HTTP proxy request")
	}
	return readTargetResponse(conn, req, &p)
}

func readTargetResponse(conn net.Conn, req *http.Request, forwardProxy *proxy) (string, *checkError) {
	lim := &limitedConn{Conn: conn, remaining: maxHeaderBytes}
	br := bufio.NewReaderSize(lim, 4096)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		if c := timeoutCondition(err); c != "" {
			return "", newCheckError(c, "validation response: "+err.Error(), false)
		}
		if forwardProxy != nil {
			return "", newCheckError(condProtocol, "invalid response from HTTP proxy: "+err.Error(), false)
		}
		return "", newCheckError(condTargetError, "invalid validation response: "+err.Error(), true)
	}
	lim.remaining = unlimitedRead
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		// Connectivity-check endpoints (generate_204) return no body and no
		// client IP; a validated tunnel plus HTTP 204 is sufficient.
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		if forwardProxy != nil {
			switch resp.StatusCode {
			case http.StatusProxyAuthRequired, http.StatusUnauthorized:
				if forwardProxy.HasAuth {
					return "", newCheckError(condAuthFailed, "proxy rejected credentials: "+resp.Status, false)
				}
				return "", newCheckError(condAuthRequired, "proxy requires authentication: "+resp.Status, false)
			case http.StatusForbidden:
				return "", newCheckError(condForbidden, "proxy denied request: "+resp.Status, false)
			default:
				// For a forward proxy the response usually comes from the
				// target itself (or the proxy's upstream fetch), so another
				// validation target may still succeed.
				return "", newCheckError(condTargetError, "proxied target returned "+resp.Status, true)
			}
		}
		return "", newCheckError(condTargetError, "validation target returned "+resp.Status, true)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		if c := timeoutCondition(err); c != "" {
			return "", newCheckError(c, "read validation body: "+err.Error(), false)
		}
		if forwardProxy != nil {
			return "", newCheckError(condProtocol, "read proxied validation body: "+err.Error(), false)
		}
		return "", newCheckError(condTargetError, "read validation body: "+err.Error(), true)
	}
	if len(body) > maxResponseBody {
		return "", newCheckError(condTargetError, "validation response body is too large", true)
	}
	ip, ok := parseIPResponse(body)
	if !ok {
		return "", newCheckError(condTargetError, "validation response did not contain a valid IP", true)
	}
	return ip, nil
}

func parseIPResponse(body []byte) (string, bool) {
	text := strings.TrimSpace(string(body))
	if ip := net.ParseIP(text); ip != nil && !ip.IsUnspecified() {
		return ip.String(), true
	}
	var obj struct {
		IP     string `json:"ip"`
		Origin string `json:"origin"`
	}
	if err := json.Unmarshal(body, &obj); err == nil {
		if ip := net.ParseIP(strings.TrimSpace(obj.IP)); ip != nil && !ip.IsUnspecified() {
			return ip.String(), true
		}
		if obj.Origin != "" {
			first := strings.TrimSpace(strings.SplitN(obj.Origin, ",", 2)[0])
			if ip := net.ParseIP(first); ip != nil && !ip.IsUnspecified() {
				return ip.String(), true
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			if ip := net.ParseIP(strings.TrimSpace(strings.TrimPrefix(line, "ip="))); ip != nil && !ip.IsUnspecified() {
				return ip.String(), true
			}
		}
	}
	return "", false
}

func socksProtocolIOError(err error, prefix string) *checkError {
	if c := timeoutCondition(err); c != "" {
		return newCheckError(c, prefix+": "+err.Error(), false)
	}
	return newCheckError(condProtocol, prefix+": "+err.Error(), false)
}

func socks5Handshake(ctx context.Context, conn net.Conn, p proxy, t *target) *checkError {
	methods := []byte{0x00}
	if p.HasAuth {
		// Prefer username/password when credentials were provided, but still
		// accept a proxy that permits unauthenticated clients.
		methods = []byte{0x02, 0x00}
	}
	greeting := make([]byte, 0, 2+len(methods))
	greeting = append(greeting, 5, byte(len(methods)))
	greeting = append(greeting, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return socksProtocolIOError(err, "SOCKS5 greeting write")
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return socksProtocolIOError(err, "SOCKS5 greeting read")
	}
	if resp[0] != 5 {
		return newCheckError(condProtocol, "not a SOCKS5 proxy", false)
	}
	switch resp[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		if !p.HasAuth {
			return newCheckError(condAuthRequired, "SOCKS5 proxy requires username/password authentication", false)
		}
		if ce := socks5Authenticate(conn, p); ce != nil {
			return ce
		}
	case 0xff:
		if p.HasAuth {
			return newCheckError(condAuthFailed, "SOCKS5 proxy rejected authentication methods", false)
		}
		return newCheckError(condAuthRequired, "SOCKS5 proxy requires authentication", false)
	default:
		return newCheckError(condProtocol, fmt.Sprintf("SOCKS5 proxy selected unsupported auth method 0x%02x", resp[1]), false)
	}
	return socks5Connect(ctx, conn, p, t)
}

func socks5Authenticate(conn net.Conn, p proxy) *checkError {
	req := make([]byte, 0, 3+len(p.User)+len(p.Pass))
	req = append(req, 1, byte(len(p.User)))
	req = append(req, p.User...)
	req = append(req, byte(len(p.Pass)))
	req = append(req, p.Pass...)
	if _, err := conn.Write(req); err != nil {
		return socksProtocolIOError(err, "SOCKS5 auth write")
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return socksProtocolIOError(err, "SOCKS5 auth read")
	}
	if resp[0] != 1 {
		return newCheckError(condProtocol, "invalid SOCKS5 authentication response", false)
	}
	if resp[1] != 0 {
		return newCheckError(condAuthFailed, fmt.Sprintf("SOCKS5 authentication failed (status %d)", resp[1]), false)
	}
	return nil
}

func socks5TargetAddress(ctx context.Context, p proxy, t *target) (byte, []byte, *checkError) {
	if ip := net.ParseIP(t.Host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return 1, v4, nil
		}
		return 4, ip.To16(), nil
	}
	if p.Scheme == "socks5h" {
		if len(t.Host) > 255 {
			return 0, nil, newCheckError(condTargetError, "target hostname is too long for SOCKS5", true)
		}
		addr := make([]byte, 1+len(t.Host))
		addr[0] = byte(len(t.Host))
		copy(addr[1:], t.Host)
		return 3, addr, nil
	}
	ip, ce := resolveTargetIPv4Preferred(ctx, t.Host)
	if ce != nil {
		return 0, nil, ce
	}
	if v4 := ip.To4(); v4 != nil {
		return 1, v4, nil
	}
	return 4, ip.To16(), nil
}

func resolveTargetIPv4Preferred(ctx context.Context, host string) (net.IP, *checkError) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if c := timeoutCondition(err); c != "" {
			return nil, newCheckError(c, "resolve target "+host+": "+err.Error(), false)
		}
		return nil, newCheckError(condTargetError, "resolve target "+host+": "+err.Error(), true)
	}
	var v6 net.IP
	for _, ia := range ips {
		if v4 := ia.IP.To4(); v4 != nil {
			return v4, nil
		}
		if v6 == nil {
			v6 = ia.IP
		}
	}
	if v6 != nil {
		return v6, nil
	}
	return nil, newCheckError(condTargetError, "target "+host+" has no addresses", true)
}

func resolveTargetIPv4(ctx context.Context, host string) (net.IP, *checkError) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, newCheckError(condTargetError, "SOCKS4 requires an IPv4 target", true)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if c := timeoutCondition(err); c != "" {
			return nil, newCheckError(c, "resolve target "+host+": "+err.Error(), false)
		}
		return nil, newCheckError(condTargetError, "resolve target "+host+": "+err.Error(), true)
	}
	for _, ia := range ips {
		if v4 := ia.IP.To4(); v4 != nil {
			return v4, nil
		}
	}
	return nil, newCheckError(condTargetError, "target "+host+" has no IPv4 address for SOCKS4", true)
}

func socks5Connect(ctx context.Context, conn net.Conn, p proxy, t *target) *checkError {
	atyp, addr, ce := socks5TargetAddress(ctx, p, t)
	if ce != nil {
		return ce
	}
	port, _ := strconv.Atoi(t.Port)
	req := make([]byte, 0, 6+len(addr))
	req = append(req, 5, 1, 0, atyp)
	req = append(req, addr...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return socksProtocolIOError(err, "SOCKS5 CONNECT write")
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return socksProtocolIOError(err, "SOCKS5 CONNECT read")
	}
	if head[0] != 5 {
		return newCheckError(condProtocol, "invalid SOCKS5 CONNECT response", false)
	}
	if head[1] != 0 {
		return socks5ReplyError(head[1])
	}
	switch head[3] {
	case 1:
		var skip [4]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			return socksProtocolIOError(err, "SOCKS5 CONNECT read")
		}
	case 4:
		var skip [16]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			return socksProtocolIOError(err, "SOCKS5 CONNECT read")
		}
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return socksProtocolIOError(err, "SOCKS5 CONNECT read")
		}
		if length[0] > 0 {
			skip := make([]byte, int(length[0]))
			if _, err := io.ReadFull(conn, skip); err != nil {
				return socksProtocolIOError(err, "SOCKS5 CONNECT read")
			}
		}
	default:
		return newCheckError(condProtocol, "invalid SOCKS5 bound address type", false)
	}
	var boundPort [2]byte
	if _, err := io.ReadFull(conn, boundPort[:]); err != nil {
		return socksProtocolIOError(err, "SOCKS5 CONNECT read")
	}
	return nil
}

func socks5ReplyError(rep byte) *checkError {
	switch rep {
	case 1:
		return newCheckError(condProxyError, "SOCKS5 general failure", false)
	case 2:
		return newCheckError(condForbidden, "SOCKS5 connection not allowed by ruleset", false)
	case 3:
		return newCheckError(condTargetError, "SOCKS5 target network unreachable", true)
	case 4:
		return newCheckError(condTargetError, "SOCKS5 target host unreachable", true)
	case 5:
		return newCheckError(condTargetError, "SOCKS5 target connection refused", true)
	case 6:
		return newCheckError(condTargetError, "SOCKS5 target connection TTL expired", true)
	case 7:
		return newCheckError(condProtocol, "SOCKS5 CONNECT command not supported", false)
	case 8:
		return newCheckError(condProtocol, "SOCKS5 address type not supported", false)
	default:
		return newCheckError(condProtocol, fmt.Sprintf("SOCKS5 unknown reply code 0x%02x", rep), false)
	}
}

func socks4Handshake(ctx context.Context, conn net.Conn, p proxy, t *target) *checkError {
	var ip4 net.IP
	var domain string
	if ip := net.ParseIP(t.Host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			ip4 = v4
		} else {
			return newCheckError(condTargetError, "SOCKS4 requires an IPv4 target", true)
		}
	} else if p.Scheme == "socks4a" {
		ip4 = net.IPv4(0, 0, 0, 1).To4()
		domain = t.Host
	} else {
		var ce *checkError
		ip4, ce = resolveTargetIPv4(ctx, t.Host)
		if ce != nil {
			return ce
		}
	}
	port, _ := strconv.Atoi(t.Port)
	user := p.User
	req := make([]byte, 0, 9+len(user)+len(domain)+1)
	req = append(req, 4, 1, byte(port>>8), byte(port))
	req = append(req, ip4...)
	req = append(req, user...)
	req = append(req, 0)
	if domain != "" {
		req = append(req, domain...)
		req = append(req, 0)
	}
	if _, err := conn.Write(req); err != nil {
		return socksProtocolIOError(err, "SOCKS4 request write")
	}
	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return socksProtocolIOError(err, "SOCKS4 reply read")
	}
	if resp[0] != 0 && resp[0] != 4 {
		return newCheckError(condProtocol, "not a SOCKS4 proxy", false)
	}
	switch resp[1] {
	case 90:
		return nil
	case 91:
		return newCheckError(condTargetError, "SOCKS4 request rejected or failed", true)
	case 92:
		return newCheckError(condAuthRequired, "SOCKS4 proxy requires identd", false)
	case 93:
		return newCheckError(condAuthFailed, "SOCKS4 proxy rejected user ID", false)
	default:
		return newCheckError(condProtocol, fmt.Sprintf("SOCKS4 request failed with reply 0x%02x", resp[1]), false)
	}
}

func probeBaseline(ctx context.Context, targets []*target, timeout time.Duration, insecure bool) ([]*target, []string) {
	bTimeout := baselineTimeout
	if timeout < bTimeout {
		bTimeout = timeout
	}
	bctx, cancel := context.WithTimeout(ctx, bTimeout)
	defer cancel()

	results := make([]baselineResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t *target) {
			defer wg.Done()
			ip, ce := probeDirect(bctx, t, insecure)
			if ce != nil {
				results[i] = baselineResult{target: t}
				return
			}
			results[i] = baselineResult{target: t, ok: true, ip: ip}
		}(i, t)
	}
	wg.Wait()

	var healthy []*target
	var ips []string
	seenIP := make(map[string]struct{})
	for _, r := range results {
		if !r.ok {
			continue
		}
		healthy = append(healthy, r.target)
		if r.ip == "" {
			continue
		}
		if _, ok := seenIP[r.ip]; !ok {
			seenIP[r.ip] = struct{}{}
			ips = append(ips, r.ip)
		}
	}
	return healthy, ips
}

func probeDirect(ctx context.Context, t *target, insecure bool) (string, *checkError) {
	d := net.Dialer{KeepAlive: -1}
	conn, err := d.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return "", classifyDialError(err)
	}
	defer conn.Close()
	setConnDeadline(conn, ctx)
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()

	c := conn
	if t.TLS {
		tc := tls.Client(conn, &tls.Config{
			ServerName:         t.Host,
			InsecureSkipVerify: insecure,
			NextProtos:         []string{"http/1.1"},
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			if c := timeoutCondition(err); c != "" {
				return "", newCheckError(c, "direct target TLS: "+err.Error(), false)
			}
			return "", newCheckError(condTargetError, "direct target TLS: "+err.Error(), true)
		}
		c = tc
	}
	return fetchTarget(c, t)
}

type geoInfo struct {
	Country     string
	CountryCode string
	City        string
	ASN         int
	Org         string
	IPType      string
}

type geoResult struct {
	info    geoInfo
	err     string
	limited bool
}

type geoEntry struct {
	done chan struct{}
	res  geoResult
}

type geoClient struct {
	endpoint    *url.URL
	timeout     time.Duration
	httpClient  *http.Client
	sem         chan struct{}
	mu          sync.Mutex
	entries     map[string]*geoEntry
	unique      int
	failures    int
	cacheHits   int
	rateLimited bool
}

func newGeoClient(endpoint string, timeout time.Duration, insecure bool) *geoClient {
	base, _ := url.Parse(endpoint)
	tr := &http.Transport{
		Proxy: nil, // always query the geo API directly, never via a proxy env var
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure},
	}
	return &geoClient{
		endpoint: base,
		timeout:  timeout,
		httpClient: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sem:     make(chan struct{}, geoMaxConcurrency),
		entries: make(map[string]*geoEntry),
	}
}

func (g *geoClient) lookup(ctx context.Context, ip string) (geoInfo, error) {
	g.mu.Lock()
	if e, ok := g.entries[ip]; ok {
		g.cacheHits++
		g.mu.Unlock()
		select {
		case <-e.done:
			if e.res.err != "" {
				return geoInfo{}, errors.New(e.res.err)
			}
			return e.res.info, nil
		case <-ctx.Done():
			return geoInfo{}, errors.New("geo lookup canceled")
		}
	}
	if g.rateLimited {
		g.mu.Unlock()
		return geoInfo{}, errors.New("geo API rate limit exceeded")
	}
	e := &geoEntry{done: make(chan struct{})}
	g.entries[ip] = e
	g.unique++
	g.mu.Unlock()

	res := g.fetch(ctx, ip)

	g.mu.Lock()
	e.res = res
	if res.limited {
		g.rateLimited = true
	}
	if res.err != "" {
		g.failures++
	}
	g.mu.Unlock()
	close(e.done)
	if res.err != "" {
		return geoInfo{}, errors.New(res.err)
	}
	return res.info, nil
}

func (g *geoClient) fetch(ctx context.Context, ip string) geoResult {
	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	case <-ctx.Done():
		return geoResult{err: "geo lookup canceled"}
	}

	lctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	g.mu.Lock()
	limited := g.rateLimited
	g.mu.Unlock()
	if limited {
		return geoResult{err: "geo API rate limit exceeded", limited: true}
	}

	if g.endpoint == nil {
		return geoResult{err: "invalid geo endpoint"}
	}
	u := *g.endpoint
	u.Path = "/" + ip
	q := u.Query()
	q.Set("fields", "success,message,country,country_code,city,connection")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(lctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return geoResult{err: "geo request: " + err.Error()}
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return geoResult{err: "geo lookup canceled"}
		}
		if timeoutCondition(err) == condTimeout {
			return geoResult{err: "geo lookup timed out"}
		}
		return geoResult{err: "geo lookup failed: " + err.Error()}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGeoBody+1))
	if err != nil {
		if timeoutCondition(err) == condTimeout {
			return geoResult{err: "geo lookup timed out"}
		}
		return geoResult{err: "read geo response: " + err.Error()}
	}
	if len(body) > maxGeoBody {
		return geoResult{err: "geo response is too large"}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return geoResult{err: "geo API rate limit exceeded", limited: true}
	}
	if resp.StatusCode != http.StatusOK {
		return geoResult{err: fmt.Sprintf("geo API returned %s", resp.Status)}
	}

	var payload struct {
		Success     bool   `json:"success"`
		Message     string `json:"message"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
		Connection  struct {
			ASN  int    `json:"asn"`
			Org  string `json:"org"`
			ISP  string `json:"isp"`
			Type string `json:"type"`
		} `json:"connection"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return geoResult{err: "invalid geo response"}
	}
	if !payload.Success {
		msg := strings.TrimSpace(payload.Message)
		if msg == "" {
			msg = "lookup rejected"
		}
		return geoResult{err: "geo lookup: " + msg}
	}

	org := strings.TrimSpace(payload.Connection.Org)
	if org == "" {
		org = strings.TrimSpace(payload.Connection.ISP)
	}
	return geoResult{info: geoInfo{
		Country:     strings.TrimSpace(payload.Country),
		CountryCode: strings.ToUpper(strings.TrimSpace(payload.CountryCode)),
		City:        strings.TrimSpace(payload.City),
		ASN:         payload.Connection.ASN,
		Org:         org,
		IPType:      classifyIPType(payload.Connection.Type),
	}}
}

func (g *geoClient) stats() (unique, failures, cacheHits int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.unique, g.failures, g.cacheHits
}

func classifyIPType(asnType string) string {
	switch strings.ToLower(strings.TrimSpace(asnType)) {
	case "hosting":
		return "datacenter"
	case "isp":
		return "residential"
	case "business", "education", "government", "mobile":
		return strings.ToLower(strings.TrimSpace(asnType))
	default:
		return "unknown"
	}
}

func enrichResult(ctx context.Context, p proxy, r *Result, exitTargets []*target, opts checkOptions, geo *geoClient) {
	if r.ExitIP == "" {
		ip, msg := lookupExitIP(ctx, p, exitTargets, opts)
		if ip == "" {
			r.GeoError = "exit IP lookup failed: " + msg
			return
		}
		r.ExitIP = ip
	}
	info, err := geo.lookup(ctx, r.ExitIP)
	if err != nil {
		r.GeoError = err.Error()
		return
	}
	r.Country = info.Country
	r.CountryCode = info.CountryCode
	r.City = info.City
	r.ASN = info.ASN
	r.Org = info.Org
	r.IPType = info.IPType
}

func lookupExitIP(ctx context.Context, p proxy, targets []*target, opts checkOptions) (string, string) {
	lctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	last := "no exit IP target succeeded"
	for _, t := range targets {
		if ctx.Err() != nil {
			return "", "check canceled"
		}
		ip, ce := checkViaTarget(lctx, p, t, opts.insecure)
		if ce == nil {
			if ip != "" {
				return ip, ""
			}
			last = "exit IP target returned no IP"
		} else {
			last = ce.message
		}
		if lctx.Err() != nil {
			break
		}
	}
	return "", last
}

type outputWriter struct {
	format string
	bw     *bufio.Writer
	cw     *csv.Writer
}

func newOutputWriter(format string, w io.Writer) *outputWriter {
	ow := &outputWriter{
		format: format,
		bw:     bufio.NewWriterSize(w, 64*1024),
	}
	if format == "csv" {
		ow.cw = csv.NewWriter(ow.bw)
		_ = ow.cw.Write([]string{
			"line", "alive", "condition", "proxy", "scheme", "host", "port",
			"latency_ms", "exit_ip", "target", "error",
			"country", "country_code", "city", "asn", "org", "ip_type", "geo_error",
		})
	}
	return ow
}

func (o *outputWriter) write(r Result) error {
	switch o.format {
	case "jsonl":
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := o.bw.Write(b); err != nil {
			return err
		}
		return o.bw.WriteByte('\n')
	case "csv":
		port := ""
		if r.Port > 0 {
			port = strconv.Itoa(r.Port)
		}
		asn := ""
		if r.ASN > 0 {
			asn = strconv.Itoa(r.ASN)
		}
		rec := []string{
			strconv.Itoa(r.Line),
			strconv.FormatBool(r.Alive),
			r.Condition,
			r.Proxy,
			r.Scheme,
			r.Host,
			port,
			strconv.FormatInt(r.LatencyMS, 10),
			r.ExitIP,
			r.Target,
			r.Error,
			r.Country,
			r.CountryCode,
			r.City,
			asn,
			r.Org,
			r.IPType,
			r.GeoError,
		}
		if err := o.cw.Write(rec); err != nil {
			return err
		}
		return o.cw.Error()
	default:
		if r.Condition == condInvalid {
			_, err := fmt.Fprintf(o.bw, "INVALID line=%d error=%q\n", r.Line, singleLine(r.Error))
			return err
		}
		if r.Alive {
			if _, err := fmt.Fprintf(o.bw, "ALIVE proxy=%s latency=%dms", r.Proxy, r.LatencyMS); err != nil {
				return err
			}
			if r.ExitIP != "" {
				if _, err := fmt.Fprintf(o.bw, " exit_ip=%s", r.ExitIP); err != nil {
					return err
				}
			}
			if r.Country != "" {
				if _, err := fmt.Fprintf(o.bw, " country=%s", textValue(r.Country)); err != nil {
					return err
				}
			}
			if r.CountryCode != "" {
				if _, err := fmt.Fprintf(o.bw, " country_code=%s", r.CountryCode); err != nil {
					return err
				}
			}
			if r.City != "" {
				if _, err := fmt.Fprintf(o.bw, " city=%s", textValue(r.City)); err != nil {
					return err
				}
			}
			if r.IPType != "" {
				if _, err := fmt.Fprintf(o.bw, " ip_type=%s", r.IPType); err != nil {
					return err
				}
			}
			if r.ASN > 0 {
				if _, err := fmt.Fprintf(o.bw, " asn=AS%d", r.ASN); err != nil {
					return err
				}
			}
			if r.Org != "" {
				if _, err := fmt.Fprintf(o.bw, " org=%s", textValue(r.Org)); err != nil {
					return err
				}
			}
			if r.GeoError != "" {
				if _, err := fmt.Fprintf(o.bw, " geo_error=%q", singleLine(r.GeoError)); err != nil {
					return err
				}
			}
			if r.Target != "" {
				if _, err := fmt.Fprintf(o.bw, " target=%s", r.Target); err != nil {
					return err
				}
			}
			return o.bw.WriteByte('\n')
		}
		if _, err := fmt.Fprintf(o.bw, "DEAD proxy=%s condition=%s latency=%dms",
			r.Proxy, r.Condition, r.LatencyMS); err != nil {
			return err
		}
		if r.Target != "" {
			if _, err := fmt.Fprintf(o.bw, " target=%s", r.Target); err != nil {
				return err
			}
		}
		if r.Error != "" {
			if _, err := fmt.Fprintf(o.bw, " error=%q", singleLine(r.Error)); err != nil {
				return err
			}
		}
		return o.bw.WriteByte('\n')
	}
}

func (o *outputWriter) flush() error {
	if o.cw != nil {
		o.cw.Flush()
		if err := o.cw.Error(); err != nil {
			return err
		}
	}
	return o.bw.Flush()
}

func singleLine(s string) string {
	if !strings.ContainsAny(s, "\r\n\t") {
		return s
	}
	r := strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")
	return r.Replace(s)
}

func textValue(s string) string {
	s = singleLine(s)
	if s == "" || strings.ContainsAny(s, " \t\"\\=") {
		return strconv.Quote(s)
	}
	return s
}

func printSummary(w io.Writer, st *stats, prod producerSummary, elapsed time.Duration, directIPs []string, baseline, baselineHealthy, interrupted bool, geo *geoClient) {
	label := "Summary"
	if interrupted {
		label = "Summary (interrupted)"
	}
	fmt.Fprintf(w, "%s: checked=%d alive=%d dead=%d invalid=%d duplicates=%d input_lines=%d\n",
		label, st.checked, st.alive, st.dead, st.invalid, prod.duplicates, prod.lines)

	if len(st.conditions) > 0 {
		conds := make([]string, 0, len(st.conditions))
		for c := range st.conditions {
			conds = append(conds, c)
		}
		sort.Strings(conds)
		parts := make([]string, 0, len(conds))
		for _, c := range conds {
			parts = append(parts, fmt.Sprintf("%s:%d", c, st.conditions[c]))
		}
		fmt.Fprintf(w, "Conditions: %s\n", strings.Join(parts, " "))
	}
	if geo != nil {
		unique, failed, cached := geo.stats()
		fmt.Fprintf(w, "Geo: unique=%d failed=%d cache_hits=%d\n", unique, failed, cached)
	}
	if !baseline {
		fmt.Fprintln(w, "Direct egress: skipped (-baseline=false)")
	} else if len(directIPs) > 0 {
		fmt.Fprintf(w, "Direct egress: %s\n", strings.Join(directIPs, ", "))
	} else if baselineHealthy {
		fmt.Fprintln(w, "Direct egress: not reported by validation targets")
	} else {
		fmt.Fprintln(w, "Direct egress: unavailable (all configured targets used)")
	}
	rate := 0.0
	if elapsed > 0 {
		rate = float64(st.checked) / elapsed.Seconds()
	}
	fmt.Fprintf(w, "Elapsed: %s (%.1f proxies/s)\n", elapsed.Round(time.Millisecond), rate)
}
