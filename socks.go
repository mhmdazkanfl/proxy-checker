package main

import (
	"context"
	"fmt"
	"io"
	"net"
)

var (
	socks5GreetingNoAuth = []byte{5, 1, 0}
	socks5GreetingAuth   = []byte{5, 2, 2, 0}
	socks5Replies        = map[byte]struct {
		cond, msg string
		retry     bool
	}{
		1: {cProxyError, "SOCKS5 general failure", false},
		2: {cForbidden, "SOCKS5 connection not allowed by ruleset", false},
		3: {cTargetError, "SOCKS5 target network unreachable", true},
		4: {cTargetError, "SOCKS5 target host unreachable", true},
		5: {cTargetError, "SOCKS5 target connection refused", true},
		6: {cTargetError, "SOCKS5 target connection TTL expired", true},
		7: {cProtocol, "SOCKS5 CONNECT command not supported", false},
		8: {cProtocol, "SOCKS5 address type not supported", false},
	}
	socks4Replies = map[byte]struct {
		cond, msg string
		retry     bool
	}{
		91: {cTargetError, "SOCKS4 request rejected or failed", true},
		92: {cAuthRequired, "SOCKS4 proxy requires identd", false},
		93: {cAuthFailed, "SOCKS4 proxy rejected user ID", false},
	}
)

func socksWrite(conn net.Conn, b []byte, prefix string) *checkError {
	if _, err := conn.Write(b); err != nil {
		return classifyIO(err, prefix, cProtocol, false)
	}
	return nil
}

func socksRead(conn net.Conn, b []byte, prefix string) *checkError {
	if _, err := io.ReadFull(conn, b); err != nil {
		return classifyIO(err, prefix, cProtocol, false)
	}
	return nil
}

func socks5Handshake(ctx context.Context, conn net.Conn, p proxy, t *target) *checkError {
	greeting := socks5GreetingNoAuth
	if len(p.auth) > 0 {
		greeting = socks5GreetingAuth
	}
	if ce := socksWrite(conn, greeting, "SOCKS5 greeting write"); ce != nil {
		return ce
	}
	var resp [2]byte
	if ce := socksRead(conn, resp[:], "SOCKS5 greeting read"); ce != nil {
		return ce
	}
	if resp[0] != 5 {
		return cerr(cProtocol, "not a SOCKS5 proxy", false)
	}
	switch resp[1] {
	case 0:
	case 2:
		if len(p.auth) == 0 {
			return cerr(cAuthRequired, "SOCKS5 proxy requires username/password authentication", false)
		}
		if ce := socks5Authenticate(conn, p); ce != nil {
			return ce
		}
	case 0xff:
		if len(p.auth) > 0 {
			return cerr(cAuthFailed, "SOCKS5 proxy rejected authentication methods", false)
		}
		return cerr(cAuthRequired, "SOCKS5 proxy requires authentication", false)
	default:
		return cerr(cProtocol, fmt.Sprintf("SOCKS5 proxy selected unsupported auth method 0x%02x", resp[1]), false)
	}
	return socks5Connect(ctx, conn, p, t)
}

func socks5Authenticate(conn net.Conn, p proxy) *checkError {
	req := []byte{1, byte(len(p.user))}
	req = append(req, p.user...)
	req = append(req, byte(len(p.pass)))
	req = append(req, p.pass...)
	if ce := socksWrite(conn, req, "SOCKS5 auth write"); ce != nil {
		return ce
	}
	var resp [2]byte
	if ce := socksRead(conn, resp[:], "SOCKS5 auth read"); ce != nil {
		return ce
	}
	if resp[0] != 1 {
		return cerr(cProtocol, "invalid SOCKS5 authentication response", false)
	}
	if resp[1] != 0 {
		return cerr(cAuthFailed, fmt.Sprintf("SOCKS5 authentication failed (status %d)", resp[1]), false)
	}
	return nil
}

func socks5TargetAddress(ctx context.Context, p proxy, t *target) (byte, []byte, *checkError) {
	if t.ip != nil {
		if v4 := t.ip.To4(); v4 != nil {
			return 1, v4, nil
		}
		return 4, t.ip.To16(), nil
	}
	if p.scheme == "socks5h" {
		if len(t.host) > 255 {
			return 0, nil, cerr(cTargetError, "target hostname is too long for SOCKS5", true)
		}
		return 3, append([]byte{byte(len(t.host))}, t.host...), nil
	}
	ip, ce := resolveIP(ctx, t.host, true)
	if ce != nil {
		return 0, nil, ce
	}
	if v4 := ip.To4(); v4 != nil {
		return 1, v4, nil
	}
	return 4, ip.To16(), nil
}

func resolveIP(ctx context.Context, host string, allowV6 bool) (net.IP, *checkError) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		if allowV6 {
			return ip, nil
		}
		return nil, cerr(cTargetError, "SOCKS4 requires an IPv4 target", true)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if c := timeoutCondition(err); c != "" {
			return nil, cerr(c, "resolve target "+host+": "+err.Error(), false)
		}
		return nil, cerr(cTargetError, "resolve target "+host+": "+err.Error(), true)
	}
	var v6 net.IP
	for _, ia := range ips {
		if v4 := ia.IP.To4(); v4 != nil {
			return v4, nil
		}
		if allowV6 && v6 == nil {
			v6 = ia.IP
		}
	}
	if v6 != nil {
		return v6, nil
	}
	if !allowV6 {
		return nil, cerr(cTargetError, "target "+host+" has no IPv4 address for SOCKS4", true)
	}
	return nil, cerr(cTargetError, "target "+host+" has no addresses", true)
}

func socks5Connect(ctx context.Context, conn net.Conn, p proxy, t *target) *checkError {
	atyp, addr, ce := socks5TargetAddress(ctx, p, t)
	if ce != nil {
		return ce
	}
	req := append([]byte{5, 1, 0, atyp}, addr...)
	req = append(req, byte(t.portNum>>8), byte(t.portNum))
	if ce := socksWrite(conn, req, "SOCKS5 CONNECT write"); ce != nil {
		return ce
	}
	var head [4]byte
	if ce := socksRead(conn, head[:], "SOCKS5 CONNECT read"); ce != nil {
		return ce
	}
	if head[0] != 5 {
		return cerr(cProtocol, "invalid SOCKS5 CONNECT response", false)
	}
	if head[1] != 0 {
		if e, ok := socks5Replies[head[1]]; ok {
			return cerr(e.cond, e.msg, e.retry)
		}
		return cerr(cProtocol, fmt.Sprintf("SOCKS5 unknown reply code 0x%02x", head[1]), false)
	}
	addrLen := 0
	switch head[3] {
	case 1:
		addrLen = 4
	case 4:
		addrLen = 16
	case 3:
		var l [1]byte
		if ce := socksRead(conn, l[:], "SOCKS5 CONNECT read"); ce != nil {
			return ce
		}
		addrLen = int(l[0])
	default:
		return cerr(cProtocol, "invalid SOCKS5 bound address type", false)
	}
	var skip [257]byte
	return socksRead(conn, skip[:addrLen+2], "SOCKS5 CONNECT read")
}

func socks4Handshake(ctx context.Context, conn net.Conn, p proxy, t *target) *checkError {
	var ip4 net.IP
	var domain string
	if t.ip != nil {
		if v4 := t.ip.To4(); v4 != nil {
			ip4 = v4
		} else {
			return cerr(cTargetError, "SOCKS4 requires an IPv4 target", true)
		}
	} else if p.scheme == "socks4a" {
		ip4 = net.IPv4(0, 0, 0, 1).To4()
		domain = t.host
	} else {
		var ce *checkError
		ip4, ce = resolveIP(ctx, t.host, false)
		if ce != nil {
			return ce
		}
	}
	req := []byte{4, 1, byte(t.portNum >> 8), byte(t.portNum)}
	req = append(req, ip4...)
	req = append(req, p.user...)
	req = append(req, 0)
	if domain != "" {
		req = append(req, domain...)
		req = append(req, 0)
	}
	if ce := socksWrite(conn, req, "SOCKS4 request write"); ce != nil {
		return ce
	}
	var resp [8]byte
	if ce := socksRead(conn, resp[:], "SOCKS4 reply read"); ce != nil {
		return ce
	}
	if resp[0] != 0 && resp[0] != 4 {
		return cerr(cProtocol, "not a SOCKS4 proxy", false)
	}
	if resp[1] == 90 {
		return nil
	}
	if e, ok := socks4Replies[resp[1]]; ok {
		return cerr(e.cond, e.msg, e.retry)
	}
	return cerr(cProtocol, fmt.Sprintf("SOCKS4 request failed with reply 0x%02x", resp[1]), false)
}
