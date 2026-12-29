package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
)

var (
	errHeadersTooLarge = errors.New("response headers exceed 64 KiB")
	connectRequest     = &http.Request{Method: http.MethodConnect}
	getRequest         = &http.Request{Method: http.MethodGet}
	proxyAuthPrefix    = []byte("Proxy-Authorization: ")
	crlf               = []byte("\r\n")
	doubleCRLF         = []byte("\r\n\r\n")
)

func viaHTTPProxy(ctx context.Context, conn net.Conn, p proxy, t *target, insecure bool) (string, *checkError) {
	if !t.tls {
		return httpForwardFetch(conn, p, t)
	}
	tunnel, ce := httpConnect(conn, p, t)
	if ce != nil {
		return "", ce
	}
	return fetchThroughTunnel(ctx, tunnel, t, insecure)
}

func httpConnect(conn net.Conn, p proxy, t *target) (net.Conn, *checkError) {
	req := make([]byte, 0, 128+len(t.addr)+len(p.auth))
	req = append(req, "CONNECT "+t.addr+" HTTP/1.1\r\nHost: "+t.addr+"\r\nUser-Agent: "+userAgent+
		"\r\nProxy-Connection: keep-alive\r\n"...)
	if len(p.auth) > 0 {
		req = append(req, proxyAuthPrefix...)
		req = append(req, p.auth...)
		req = append(req, crlf...)
	}
	req = append(req, crlf...)
	if ce := writeConn(conn, req, "proxy CONNECT write", cProxyError, false); ce != nil {
		return nil, ce
	}

	lim := &limitedConn{Conn: conn, remaining: maxHeaderBytes}
	br := bufio.NewReaderSize(lim, 4096)
	resp, err := http.ReadResponse(br, connectRequest)
	if err != nil {
		if c := timeoutCondition(err); c != "" {
			return nil, cerr(c, "proxy CONNECT response: "+err.Error(), false)
		}
		return nil, cerr(cProtocol, "invalid HTTP proxy CONNECT response: "+err.Error(), false)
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
		return nil, proxyAuthError(len(p.auth) > 0, status)
	case http.StatusForbidden:
		return nil, cerr(cForbidden, "proxy denied CONNECT: "+status, false)
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return nil, cerr(cTargetError, "proxy CONNECT failed: "+status, true)
	default:
		return nil, cerr(cProxyError, "proxy CONNECT rejected: "+status, false)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// limitedConn bounds reads while HTTP response headers are parsed.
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

func fetchThroughTunnel(ctx context.Context, raw net.Conn, t *target, insecure bool) (string, *checkError) {
	conn := raw
	if t.tls {
		tc := tls.Client(raw, tlsConfig(t.host, insecure))
		if err := tc.HandshakeContext(ctx); err != nil {
			if c := timeoutCondition(err); c != "" {
				return "", cerr(c, "target TLS: "+err.Error(), false)
			}
			return "", cerr(cTargetError, "target TLS handshake failed: "+err.Error(), true)
		}
		conn = tc
	}
	return fetchTarget(conn, t)
}

func fetchTarget(conn net.Conn, t *target) (string, *checkError) {
	if ce := writeConn(conn, t.originReq, "write validation request", cTargetError, true); ce != nil {
		return "", ce
	}
	return readTargetResponse(conn, nil)
}

func httpForwardFetch(conn net.Conn, p proxy, t *target) (string, *checkError) {
	bufs := net.Buffers{t.proxyHead, crlf}
	if len(p.auth) > 0 {
		bufs = net.Buffers{t.proxyHead, proxyAuthPrefix, p.auth, doubleCRLF}
	}
	if _, err := bufs.WriteTo(conn); err != nil {
		return "", classifyIO(err, "write HTTP proxy request", cProxyError, false)
	}
	return readTargetResponse(conn, &p)
}

func readTargetResponse(conn net.Conn, forwardProxy *proxy) (string, *checkError) {
	lim := &limitedConn{Conn: conn, remaining: maxHeaderBytes}
	br := bufio.NewReaderSize(lim, 4096)
	resp, err := http.ReadResponse(br, getRequest)
	if err != nil {
		return "", responseError(err, forwardProxy, "validation response", "invalid response from HTTP proxy", "invalid validation response")
	}
	lim.remaining = unlimitedRead
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		if forwardProxy != nil {
			switch resp.StatusCode {
			case http.StatusProxyAuthRequired, http.StatusUnauthorized:
				return "", proxyAuthError(len(forwardProxy.auth) > 0, resp.Status)
			case http.StatusForbidden:
				return "", cerr(cForbidden, "proxy denied request: "+resp.Status, false)
			default:
				return "", cerr(cTargetError, "proxied target returned "+resp.Status, true)
			}
		}
		return "", cerr(cTargetError, "validation target returned "+resp.Status, true)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return "", responseError(err, forwardProxy, "read validation body", "read proxied validation body", "read validation body")
	}
	if len(body) > maxResponseBody {
		return "", cerr(cTargetError, "validation response body is too large", true)
	}
	ip, ok := parseIPResponse(body)
	if !ok {
		return "", cerr(cTargetError, "validation response did not contain a valid IP", true)
	}
	return ip, nil
}

func proxyAuthError(hasAuth bool, status string) *checkError {
	if hasAuth {
		return cerr(cAuthFailed, "proxy rejected credentials: "+status, false)
	}
	return cerr(cAuthRequired, "proxy requires authentication: "+status, false)
}

func responseError(err error, forwardProxy *proxy, timeoutPrefix, proxyMsg, targetMsg string) *checkError {
	if c := timeoutCondition(err); c != "" {
		return cerr(c, timeoutPrefix+": "+err.Error(), false)
	}
	if forwardProxy != nil {
		return cerr(cProtocol, proxyMsg+": "+err.Error(), false)
	}
	return cerr(cTargetError, targetMsg+": "+err.Error(), true)
}

func parseIPValue(s string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || ip.IsUnspecified() {
		return "", false
	}
	return ip.String(), true
}

func parseIPResponse(body []byte) (string, bool) {
	text := strings.TrimSpace(string(body))
	if ip, ok := parseIPValue(text); ok {
		return ip, true
	}
	var obj struct {
		IP     string `json:"ip"`
		Origin string `json:"origin"`
	}
	if json.Unmarshal(body, &obj) == nil {
		if ip, ok := parseIPValue(obj.IP); ok {
			return ip, true
		}
		if first, _, _ := strings.Cut(obj.Origin, ","); obj.Origin != "" {
			if ip, ok := parseIPValue(first); ok {
				return ip, true
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			if ip, ok := parseIPValue(v); ok {
				return ip, true
			}
		}
	}
	return "", false
}
