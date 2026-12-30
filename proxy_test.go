package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseProxyLine(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:8080":                       "http://127.0.0.1:8080",
		"SOCKS5://u:p%40ss@[2001:db8::1]:1080": "socks5://[2001:db8::1]:1080",
		"https://@h:443":                       "https://h:443",
	} {
		if p, err := parseProxyLine(in); err != nil || p.display() != want {
			t.Errorf("%q => %q, %v; want %q", in, p.display(), err, want)
		}
	}
	for _, in := range []string{"", "ftp://h:1", "h", "h:0", "http://h:1/x", "http://h:1#", "http://u:p@h:1#f", "socks5://" + strings.Repeat("u", 256) + ":p@h:1"} {
		if _, err := parseProxyLine(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestTargetsAndIP(t *testing.T) {
	ts, err := parseTargets("http://example.test/a?b=1,https://example.test:8443/,http://example.test/a?b=1")
	if err != nil || len(ts) != 2 || ts[1].portNum != 8443 || !ts[1].tls ||
		!bytes.Contains(ts[0].originReq, []byte("GET /a?b=1 HTTP/1.1\r\nHost: example.test\r\n")) ||
		!bytes.Contains(ts[0].proxyHead, []byte("GET http://example.test/a?b=1 HTTP/1.1")) {
		t.Fatalf("targets: %v %+v", err, ts)
	}
	ts2, err := parseTargets("http://example.test,http://example.test?x=1")
	if err != nil || len(ts2) != 2 ||
		!bytes.Contains(ts2[0].proxyHead, []byte("GET http://example.test/ HTTP/1.1")) ||
		!bytes.Contains(ts2[1].proxyHead, []byte("GET http://example.test/?x=1 HTTP/1.1")) {
		t.Fatalf("proxy request targets: %v %+v", err, ts2)
	}
	for _, in := range []string{"http://u:secret@x", "http://u:secret@x:bad", "http://x/#"} {
		if _, err := parseTargets(in); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("target %q: %v", in, err)
		}
	}
	for body, want := range map[string]string{"203.0.113.1\n": "203.0.113.1", `{"ip":"203.0.113.2"}`: "203.0.113.2", `{"origin":"203.0.113.3, x"}`: "203.0.113.3", "ip=203.0.113.4\n": "203.0.113.4"} {
		if got, ok := parseIPResponse([]byte(body)); !ok || got != want {
			t.Errorf("parseIPResponse(%q)=%q,%v", body, got, ok)
		}
	}
	if _, ok := parseIPResponse([]byte("0.0.0.0")); ok {
		t.Error("accepted unspecified IP")
	}
}

func TestGeoRateLimitBreaker(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", "70000")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	g := newGeoClient(srv.URL, time.Second, false)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if _, err := g.lookup(context.Background(), ip); err == nil || !strings.Contains(err.Error(), "rate limit") {
			t.Fatalf("lookup %s: %v", ip, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("geo requests = %d, want 1", hits.Load())
	}
}

func TestResolveIPLiteral(t *testing.T) {
	if ip, ce := resolveIP(context.Background(), "127.0.0.1", false); ce != nil || ip.String() != "127.0.0.1" {
		t.Errorf("v4 literal: %v %v", ip, ce)
	}
	if _, ce := resolveIP(context.Background(), "::1", false); ce == nil {
		t.Error("accepted IPv6 literal for SOCKS4")
	}
	if ip, ce := resolveIP(context.Background(), "::1", true); ce != nil || ip.String() != "::1" {
		t.Errorf("v6 literal: %v %v", ip, ce)
	}
}

func TestOutputFormats(t *testing.T) {
	rs := []Result{
		{Line: 1, Proxy: "http://h:1", Alive: true, Condition: cOK, LatencyMS: 5, ExitIP: "1.2.3.4", Country: "A B", ASN: 7, Org: "O=1", Target: "t"},
		{Line: 2, Proxy: "http://h:2", Condition: cRefused, Error: "dial\nfailed"},
		{Line: 3, Condition: cInvalid, Error: `bad "x"`},
	}
	write := func(f string) string {
		var b bytes.Buffer
		w := newOutputWriter(f, &b)
		for _, r := range rs {
			if err := w.write(r); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.flush(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	wantText := "ALIVE proxy=http://h:1 latency=5ms exit_ip=1.2.3.4 country=\"A B\" asn=AS7 org=\"O=1\" target=t\nDEAD proxy=http://h:2 condition=refused latency=0ms error=\"dial failed\"\nINVALID line=3 error=\"bad \\\"x\\\"\"\n"
	if got := write("text"); got != wantText {
		t.Errorf("text=%q", got)
	}
	lines := strings.Split(strings.TrimSpace(write("jsonl")), "\n")
	var a, b Result
	if len(lines) != 3 || json.Unmarshal([]byte(lines[0]), &a) != nil || json.Unmarshal([]byte(lines[2]), &b) != nil || !a.Alive || a.ASN != 7 || b.Condition != cInvalid {
		t.Errorf("jsonl=%q", lines)
	}
	rows, err := csv.NewReader(strings.NewReader(write("csv"))).ReadAll()
	if err != nil || len(rows) != 4 || len(rows[0]) != 18 || rows[1][14] != "7" || rows[2][10] != "dial\nfailed" {
		t.Errorf("csv=%q,%v", rows, err)
	}
}

func TestCheckProxyHTTP(t *testing.T) {
	targets, _ := parseTargets("http://example.test/x")
	for _, tc := range []struct {
		status           int
		body, cond, exit string
		auth             bool
	}{
		{204, "", cOK, "", false},
		{200, "1.2.3.4\n", cOK, "1.2.3.4", false},
		{200, "bad", cTargetError, "", false},
		{407, "", cAuthRequired, "", false},
		{407, "", cAuthFailed, "", true},
		{403, "", cForbidden, "", false},
		{502, "", cTargetError, "", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		host := strings.TrimPrefix(srv.URL, "http://")
		proxy := "http://" + host
		if tc.auth {
			proxy = "http://u:p@" + host
		}
		p, _ := parseProxyLine(proxy)
		r := checkProxy(context.Background(), p, checkOptions{targets: targets, timeout: 2 * time.Second})
		if r.Condition != tc.cond || r.Alive != (tc.cond == cOK) || r.ExitIP != tc.exit || r.Proxy != "http://"+host {
			t.Errorf("%d %q: %+v", tc.status, proxy, r)
		}
		srv.Close()
	}
}
