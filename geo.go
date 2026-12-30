package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type geoInfo struct {
	Country, CountryCode, City, Org, IPType string
	ASN                                     int
}

type geoResult struct {
	info    geoInfo
	err     string
	limited bool
}

func geoErr(msg string) geoResult { return geoResult{err: msg} }

type geoEntry struct {
	done chan struct{}
	res  geoResult
}

type geoClient struct {
	endpoint    *url.URL
	query       string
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
	var query string
	if base != nil {
		q := base.Query()
		q.Set("fields", "success,message,country,country_code,city,connection")
		query = q.Encode()
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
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
		query:    query,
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
		return geoErr("geo lookup canceled")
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
		return geoErr("invalid geo endpoint")
	}
	u := *g.endpoint
	u.Path = "/" + ip
	u.RawQuery = g.query
	req, err := http.NewRequestWithContext(lctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return geoErr("geo request: " + err.Error())
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return geoErr("geo lookup canceled")
		}
		if timeoutCondition(err) == cTimeout {
			return geoErr("geo lookup timed out")
		}
		return geoErr("geo lookup failed: " + err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return geoResult{err: "geo API rate limit exceeded", limited: true}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGeoBody+1))
	if err != nil {
		if timeoutCondition(err) == cTimeout {
			return geoErr("geo lookup timed out")
		}
		return geoErr("read geo response: " + err.Error())
	}
	if len(body) > maxGeoBody {
		return geoErr("geo response is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return geoErr(fmt.Sprintf("geo API returned %s", resp.Status))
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
		return geoErr("invalid geo response")
	}
	if !payload.Success {
		msg := strings.TrimSpace(payload.Message)
		if msg == "" {
			msg = "lookup rejected"
		}
		return geoErr("geo lookup: " + msg)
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
	v := strings.ToLower(strings.TrimSpace(asnType))
	switch v {
	case "hosting":
		return "datacenter"
	case "isp":
		return "residential"
	case "business", "education", "government", "mobile":
		return v
	default:
		return "unknown"
	}
}

func enrichResult(ctx context.Context, p proxy, r *Result, exitTargets []*target, opts checkOptions, geo *geoClient) {
	if r.ExitIP == "" {
		lctx, cancel := context.WithTimeout(ctx, opts.timeout)
		last := "no exit IP target succeeded"
		for _, t := range exitTargets {
			if ctx.Err() != nil {
				last = "check canceled"
				break
			}
			ip, ce := checkViaTarget(lctx, p, t, opts.insecure)
			if ce == nil && ip != "" {
				r.ExitIP = ip
				break
			}
			if ce == nil {
				last = "exit IP target returned no IP"
			} else {
				last = ce.msg
			}
			if lctx.Err() != nil {
				break
			}
		}
		cancel()
		if r.ExitIP == "" {
			r.GeoError = "exit IP lookup failed: " + last
			return
		}
	}
	info, err := geo.lookup(ctx, r.ExitIP)
	if err != nil {
		r.GeoError = err.Error()
		return
	}
	r.Country, r.CountryCode, r.City = info.Country, info.CountryCode, info.City
	r.ASN, r.Org, r.IPType = info.ASN, info.Org, info.IPType
}
