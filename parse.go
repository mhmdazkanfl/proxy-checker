package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// proxy is a parsed proxy endpoint. Credentials are never included in output.
type proxy struct {
	scheme, host, user, pass, addr string
	auth                           []byte
	port                           int
}

func (p proxy) display() string { return p.scheme + "://" + p.addr }

type proxyKey struct{ scheme, user, pass, addr string }

type target struct {
	raw, host, port, addr string
	originReq, proxyHead  []byte
	portNum               int
	tls                   bool
	ip                    net.IP
}

func parseProxyLine(line string) (proxy, error) {
	raw := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	scheme, rest := "http", raw
	if s, r, ok := strings.Cut(raw, "://"); ok {
		scheme, rest = strings.ToLower(s), r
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
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return proxy{}, errors.New("unexpected query or fragment in proxy address")
	}
	host, portText := u.Hostname(), u.Port()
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
	p := proxy{
		scheme: scheme, host: host, port: port, user: user, pass: pass,
		addr: net.JoinHostPort(host, strconv.Itoa(port)),
	}
	if hasAuth {
		p.auth = []byte("Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)))
	}
	return p, nil
}

func urlErrorDetail(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return "malformed proxy address"
}

func redactUserinfo(raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return raw
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndexByte(rest[:end], '@'); at >= 0 {
		rest = rest[at+1:]
	}
	return scheme + "://" + rest
}

func parseTargets(spec string) ([]*target, error) {
	var targets []*target
	seen := make(map[string]struct{})
	for _, part := range strings.Split(spec, ",") {
		raw := strings.TrimSpace(part)
		if raw == "" {
			continue
		}
		safe := redactUserinfo(raw)
		fail := func(format string, a ...any) error {
			return fmt.Errorf("%q: "+format, append([]any{safe}, a...)...)
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fail("%s", urlErrorDetail(err))
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fail("scheme must be http or https")
		}
		if u.User != nil {
			return nil, fail("target URL must not contain credentials")
		}
		host := u.Hostname()
		if host == "" {
			return nil, fail("missing host")
		}
		port := u.Port()
		if port == "" {
			port = "80"
			if scheme == "https" {
				port = "443"
			}
		}
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fail("invalid port")
		}
		if u.Fragment != "" || strings.Contains(raw, "#") {
			return nil, fail("target URL must not contain a fragment")
		}
		uri := u.RequestURI()
		if uri == "" {
			uri = "/"
		}
		u.Scheme = scheme
		raw = u.String()
		if _, ok := seen[raw]; ok {
			continue
		}
		seen[raw] = struct{}{}
		proxyURL := scheme + "://" + u.Host + uri
		head := "GET " + proxyURL + " HTTP/1.1\r\nHost: " + u.Host +
			"\r\nUser-Agent: " + userAgent + "\r\nConnection: close\r\nAccept: */*\r\n"
		targets = append(targets, &target{
			raw: raw, host: host, port: port, portNum: portNum,
			addr: net.JoinHostPort(host, port),
			tls:  scheme == "https",
			ip:   net.ParseIP(host),
			originReq: []byte("GET " + uri + " HTTP/1.1\r\nHost: " + u.Host +
				"\r\nUser-Agent: " + userAgent + "\r\nConnection: close\r\nAccept: */*\r\n\r\n"),
			proxyHead: []byte(head),
		})
	}
	if len(targets) == 0 {
		return nil, errors.New("at least one target URL is required")
	}
	return targets, nil
}
