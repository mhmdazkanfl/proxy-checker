package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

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
	cond, msg string
	retry     bool
}

func (e *checkError) Error() string { return e.msg }

func cerr(cond, msg string, retry bool) *checkError {
	return &checkError{cond, msg, retry}
}

type checkOptions struct {
	targets  []*target
	insecure bool
	timeout  time.Duration
}

var nextProtos = []string{"http/1.1"}

func tlsConfig(serverName string, insecure bool) *tls.Config {
	return &tls.Config{ServerName: serverName, InsecureSkipVerify: insecure, NextProtos: nextProtos}
}

func checkProxy(root context.Context, p proxy, opts checkOptions) Result {
	start := time.Now()
	res := Result{Proxy: p.display(), Scheme: p.scheme, Host: p.host, Port: p.port}
	ctx, cancel := context.WithTimeout(root, opts.timeout)
	defer cancel()

	var lastErr *checkError
	for _, t := range opts.targets {
		if root.Err() != nil {
			lastErr = cerr(cCanceled, "check canceled", false)
			break
		}
		ip, ce := checkViaTarget(ctx, p, t, opts.insecure)
		if ce == nil {
			res.Alive, res.Condition, res.ExitIP, res.Target = true, cOK, ip, t.raw
			res.LatencyMS = time.Since(start).Milliseconds()
			return res
		}
		res.Target = t.raw
		if root.Err() != nil {
			lastErr = cerr(cCanceled, "check canceled", false)
			break
		}
		lastErr = ce
		if !ce.retry || ctx.Err() != nil {
			break
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 50*time.Millisecond {
			break
		}
	}
	if lastErr == nil {
		lastErr = cerr(cError, "no validation targets were attempted", false)
	}
	res.Condition, res.Error = lastErr.cond, lastErr.msg
	res.LatencyMS = time.Since(start).Milliseconds()
	return res
}

func checkViaTarget(ctx context.Context, p proxy, t *target, insecure bool) (string, *checkError) {
	rawConn, ce := dialTCP(ctx, p.addr)
	if ce != nil {
		return "", ce
	}
	defer rawConn.Close()
	stop := armConn(ctx, rawConn)
	defer stop()

	conn := rawConn
	if p.scheme == "https" {
		tc := tls.Client(rawConn, tlsConfig(p.host, insecure))
		if err := tc.HandshakeContext(ctx); err != nil {
			return "", proxyTLSError(err)
		}
		conn = tc
	}
	switch p.scheme {
	case "http", "https":
		return viaHTTPProxy(ctx, conn, p, t, insecure)
	case "socks5", "socks5h":
		if ce := socks5Handshake(ctx, conn, p, t); ce != nil {
			return "", ce
		}
	case "socks4", "socks4a":
		if ce := socks4Handshake(ctx, conn, p, t); ce != nil {
			return "", ce
		}
	default:
		return "", cerr(cProtocol, "unsupported proxy scheme", false)
	}
	return fetchThroughTunnel(ctx, conn, t, insecure)
}

func dialTCP(ctx context.Context, addr string) (net.Conn, *checkError) {
	d := net.Dialer{KeepAlive: -1}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, classifyDialError(err)
	}
	return conn, nil
}

func armConn(ctx context.Context, conn net.Conn) func() bool {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
}

func timeoutCondition(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return cCanceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return cTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return cTimeout
	}
	return ""
}

func classifyDialError(err error) *checkError {
	if c := timeoutCondition(err); c != "" {
		return cerr(c, err.Error(), false)
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return cerr(cRefused, err.Error(), false)
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.EHOSTDOWN), errors.Is(err, syscall.ENETDOWN):
		return cerr(cUnreachable, err.Error(), false)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return cerr(cDNS, err.Error(), false)
	}
	return cerr(cError, err.Error(), false)
}

func proxyTLSError(err error) *checkError {
	if c := timeoutCondition(err); c != "" {
		return cerr(c, "proxy TLS: "+err.Error(), false)
	}
	return cerr(cProxyTLS, "proxy TLS handshake failed: "+err.Error(), false)
}

func classifyIO(err error, prefix, cond string, retry bool) *checkError {
	if c := timeoutCondition(err); c != "" {
		return cerr(c, prefix+": "+err.Error(), false)
	}
	return cerr(cond, prefix+": "+err.Error(), retry)
}

func writeConn(conn net.Conn, b []byte, prefix, cond string, retry bool) *checkError {
	if _, err := conn.Write(b); err != nil {
		return classifyIO(err, prefix, cond, retry)
	}
	return nil
}

func probeBaseline(ctx context.Context, targets []*target, timeout time.Duration, insecure bool) ([]*target, []string) {
	bctx, cancel := context.WithTimeout(ctx, min(baselineTimeout, timeout))
	defer cancel()
	ok := make([]bool, len(targets))
	ips := make([]string, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() {
			ip, ce := probeDirect(bctx, t, insecure)
			ok[i], ips[i] = ce == nil, ip
		})
	}
	wg.Wait()
	var healthy []*target
	var directIPs []string
	seenIP := make(map[string]struct{})
	for i, t := range targets {
		if !ok[i] {
			continue
		}
		healthy = append(healthy, t)
		if ip := ips[i]; ip != "" {
			if _, dup := seenIP[ip]; !dup {
				seenIP[ip] = struct{}{}
				directIPs = append(directIPs, ip)
			}
		}
	}
	return healthy, directIPs
}

func probeDirect(ctx context.Context, t *target, insecure bool) (string, *checkError) {
	conn, ce := dialTCP(ctx, t.addr)
	if ce != nil {
		return "", ce
	}
	defer conn.Close()
	stop := armConn(ctx, conn)
	defer stop()

	c := conn
	if t.tls {
		tc := tls.Client(conn, tlsConfig(t.host, insecure))
		if err := tc.HandshakeContext(ctx); err != nil {
			if c := timeoutCondition(err); c != "" {
				return "", cerr(c, "direct target TLS: "+err.Error(), false)
			}
			return "", cerr(cTargetError, "direct target TLS: "+err.Error(), true)
		}
		c = tc
	}
	return fetchTarget(c, t)
}
