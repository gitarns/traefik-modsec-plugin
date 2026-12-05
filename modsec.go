// Package plugin is the traefik-modsec Traefik middleware.
//
// For each request it sends the request line, headers and (up to a limit)
// body to the traefik-modsec service (protocol v1, docs/protocol.md), then
// denies the request or passes it on with its body intact.
//
// Standard library only: Traefik runs local plugins in the Yaegi interpreter.
package modsec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config is the middleware configuration (PLAN.md §7).
type Config struct {
	// ServiceURL is the traefik-modsec service, e.g. http://waf.platform.svc:8080.
	ServiceURL string `json:"serviceUrl,omitempty"`
	// Policy names the service policy; empty means the service's default.
	Policy string `json:"policy,omitempty"`
	// TimeoutMs bounds a check; past it, FailMode applies.
	TimeoutMs int `json:"timeoutMs,omitempty"`
	// FailMode is "open" (pass the request) or "closed" (answer 503) when the check fails.
	FailMode string `json:"failMode,omitempty"`
	// MaxBodyBytes is the most body inspected; the backend still gets all of it.
	MaxBodyBytes int64 `json:"maxBodyBytes,omitempty"`
	// BodyOverflow says what to do with a larger body: "truncate" (inspect the
	// first MaxBodyBytes), "skip" (inspect headers only) or "reject" (413).
	BodyOverflow string `json:"bodyOverflow,omitempty"`
	// SkipPaths are path prefixes not checked at all.
	SkipPaths []string `json:"skipPaths,omitempty"`
	// SkipMethods are methods not checked at all.
	SkipMethods []string `json:"skipMethods,omitempty"`
	// SkipContentTypes are media type prefixes whose body is not inspected (headers still are).
	SkipContentTypes []string `json:"skipContentTypes,omitempty"`
	// TokenFile holds the shared token sent as X-Waf-Token.
	TokenFile string `json:"tokenFile,omitempty"`
	// ClientIPSource is "remoteAddr" or "header:<Name>" (e.g. header:X-Forwarded-For).
	ClientIPSource string `json:"clientIpSource,omitempty"`
	// ClientIPHops picks, with a header source, the n-th address from the right:
	// 1 is the one appended by the nearest proxy. Only trust what your proxies append.
	ClientIPHops int `json:"clientIpHops,omitempty"`
	// DenyBody is the body of a deny: "json", "html" or "empty".
	DenyBody string `json:"denyBody,omitempty"`
	// ForwardScoreHeader, when set, carries "<inbound>/<threshold>" to the backend.
	ForwardScoreHeader string `json:"forwardScoreHeader,omitempty"`
	// RequestIDHeader carries the request id; generated (and set) when absent.
	RequestIDHeader string `json:"requestIdHeader,omitempty"`
}

// CreateConfig returns the defaults.
func CreateConfig() *Config {
	return &Config{
		TimeoutMs:       100,
		FailMode:        "open",
		MaxBodyBytes:    1 << 20,
		BodyOverflow:    "truncate",
		ClientIPSource:  "remoteAddr",
		ClientIPHops:    1,
		DenyBody:        "json",
		RequestIDHeader: "X-Request-Id",
	}
}

// Modsec is the middleware instance.
type Modsec struct {
	next     http.Handler
	name     string
	cfg      *Config
	checkURL string
	token    string
	ipHeader string
	client   *http.Client

	logMu   sync.Mutex
	lastLog time.Time
}

// New validates the configuration and builds the middleware.
func New(_ context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
	if cfg.ServiceURL == "" {
		return nil, fmt.Errorf("%s: serviceUrl is required", name)
	}
	if cfg.FailMode != "open" && cfg.FailMode != "closed" {
		return nil, fmt.Errorf("%s: failMode must be open or closed, got %q", name, cfg.FailMode)
	}
	if cfg.BodyOverflow != "truncate" && cfg.BodyOverflow != "skip" && cfg.BodyOverflow != "reject" {
		return nil, fmt.Errorf("%s: bodyOverflow must be truncate, skip or reject, got %q", name, cfg.BodyOverflow)
	}
	if cfg.DenyBody != "json" && cfg.DenyBody != "html" && cfg.DenyBody != "empty" {
		return nil, fmt.Errorf("%s: denyBody must be json, html or empty, got %q", name, cfg.DenyBody)
	}
	if cfg.TimeoutMs <= 0 || cfg.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("%s: timeoutMs must be > 0 and maxBodyBytes >= 0", name)
	}
	if cfg.RequestIDHeader == "" {
		cfg.RequestIDHeader = "X-Request-Id"
	}
	m := &Modsec{
		next:     next,
		name:     name,
		cfg:      cfg,
		checkURL: strings.TrimSuffix(cfg.ServiceURL, "/") + "/v1/check",
	}
	switch {
	case cfg.ClientIPSource == "" || cfg.ClientIPSource == "remoteAddr":
	case strings.HasPrefix(cfg.ClientIPSource, "header:") && len(cfg.ClientIPSource) > len("header:"):
		m.ipHeader = strings.TrimPrefix(cfg.ClientIPSource, "header:")
		if cfg.ClientIPHops < 1 {
			return nil, fmt.Errorf("%s: clientIpHops must be >= 1", name)
		}
	default:
		return nil, fmt.Errorf("%s: clientIpSource must be remoteAddr or header:<Name>, got %q", name, cfg.ClientIPSource)
	}
	if cfg.TokenFile != "" {
		b, err := os.ReadFile(cfg.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("%s: tokenFile: %w", name, err)
		}
		m.token = strings.TrimSpace(string(b))
		if m.token == "" {
			return nil, fmt.Errorf("%s: tokenFile %s is empty", name, cfg.TokenFile)
		}
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	m.client = &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 256,
			IdleConnTimeout:     90 * time.Second,
			// A closure, not the method value dialer.DialContext: Yaegi mistypes method values.
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
		},
	}
	return m, nil
}

// Wire types (crates/waf-protocol).

type peer struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type server struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	TLS  bool   `json:"tls"`
}

type bodyInfo struct {
	Length    *int64 `json:"length,omitempty"`
	Inspected int64  `json:"inspected"`
	Truncated bool   `json:"truncated"`
}

type checkMeta struct {
	V       int        `json:"v"`
	ID      string     `json:"id"`
	Policy  string     `json:"policy,omitempty"`
	Client  peer       `json:"client"`
	Server  server     `json:"server"`
	Method  string     `json:"method"`
	URI     string     `json:"uri"`
	Proto   string     `json:"proto"`
	Headers [][]string `json:"headers"`
	Body    bodyInfo   `json:"body"`
}

type score struct {
	Inbound   int `json:"inbound"`
	Threshold int `json:"threshold"`
}

type verdict struct {
	Action string `json:"action"`
	Status int    `json:"status"`
	Tx     string `json:"tx"`
	Score  score  `json:"score"`
}

// restoredBody gives the backend the inspected prefix followed by the rest
// of the original body, and closes the original.
type restoredBody struct {
	r io.Reader
	c io.Closer
}

func (b *restoredBody) Read(p []byte) (int, error) { return b.r.Read(p) }
func (b *restoredBody) Close() error               { return b.c.Close() }

func (m *Modsec) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if m.skipped(req) {
		m.next.ServeHTTP(rw, req)
		return
	}
	if m.cfg.ForwardScoreHeader != "" {
		req.Header.Del(m.cfg.ForwardScoreHeader) // never trust a client-supplied score
	}

	id := req.Header.Get(m.cfg.RequestIDHeader)
	generated := id == ""
	if generated {
		id = newID() // set on the forwarded request after the check: the WAF inspects what the client sent
	}

	body, info, err := m.readBody(req)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			m.deny(rw, id, http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(rw, "bad request body", http.StatusBadRequest)
		return
	}

	v, err := m.check(req, id, body, info)
	if generated {
		req.Header.Set(m.cfg.RequestIDHeader, id)
	}
	if err != nil {
		m.logFailure(err)
		if m.cfg.FailMode == "closed" {
			http.Error(rw, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		m.next.ServeHTTP(rw, req)
		return
	}

	if v.Action == "deny" {
		status := v.Status
		if status < 400 || status > 599 {
			status = http.StatusForbidden
		}
		m.deny(rw, id, status)
		return
	}
	if m.cfg.ForwardScoreHeader != "" {
		req.Header.Set(m.cfg.ForwardScoreHeader, strconv.Itoa(v.Score.Inbound)+"/"+strconv.Itoa(v.Score.Threshold))
	}
	m.next.ServeHTTP(rw, req)
}

func (m *Modsec) skipped(req *http.Request) bool {
	for _, meth := range m.cfg.SkipMethods {
		if strings.EqualFold(req.Method, meth) {
			return true
		}
	}
	for _, p := range m.cfg.SkipPaths {
		if strings.HasPrefix(req.URL.Path, p) {
			return true
		}
	}
	return false
}

var errTooLarge = errors.New("body larger than maxBodyBytes")

// readBody buffers at most MaxBodyBytes for inspection and puts the body back
// together for the backend.
func (m *Modsec) readBody(req *http.Request) ([]byte, bodyInfo, error) {
	var info bodyInfo
	if req.ContentLength >= 0 {
		l := req.ContentLength
		info.Length = &l
	}
	if req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0 {
		return nil, info, nil
	}
	if m.bodySkipped(req.Header.Get("Content-Type")) {
		info.Truncated = true
		return nil, info, nil
	}
	if req.ContentLength > m.cfg.MaxBodyBytes {
		// Known too large: decide before reading anything.
		switch m.cfg.BodyOverflow {
		case "reject":
			return nil, info, errTooLarge
		case "skip":
			info.Truncated = true
			return nil, info, nil
		}
	}

	orig := req.Body
	buf, err := io.ReadAll(io.LimitReader(orig, m.cfg.MaxBodyBytes+1))
	if err != nil {
		return nil, info, err
	}
	if int64(len(buf)) <= m.cfg.MaxBodyBytes {
		// Whole body read.
		req.Body = &restoredBody{r: bytes.NewReader(buf), c: orig}
		info.Inspected = int64(len(buf))
		return buf, info, nil
	}
	req.Body = &restoredBody{r: io.MultiReader(bytes.NewReader(buf), orig), c: orig}
	switch m.cfg.BodyOverflow {
	case "reject":
		return nil, info, errTooLarge
	case "skip":
		info.Truncated = true
		return nil, info, nil
	}
	buf = buf[:m.cfg.MaxBodyBytes]
	info.Inspected = int64(len(buf))
	info.Truncated = true
	return buf, info, nil
}

func (m *Modsec) bodySkipped(contentType string) bool {
	if len(m.cfg.SkipContentTypes) == 0 {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	for _, p := range m.cfg.SkipContentTypes {
		if strings.HasPrefix(ct, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

func (m *Modsec) check(req *http.Request, id string, body []byte, info bodyInfo) (*verdict, error) {
	meta := checkMeta{
		V:       1,
		ID:      id,
		Policy:  m.cfg.Policy,
		Client:  m.clientPeer(req),
		Server:  serverOf(req),
		Method:  req.Method,
		URI:     req.RequestURI,
		Proto:   req.Proto,
		Headers: headersOf(req),
		Body:    info,
	}
	if meta.URI == "" {
		meta.URI = req.URL.RequestURI()
	}
	js, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 4, 4+len(js)+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(js)))
	frame = append(frame, js...)
	frame = append(frame, body...)

	creq, err := http.NewRequestWithContext(req.Context(), http.MethodPost, m.checkURL, bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	creq.Header.Set("Content-Type", "application/x-waf-check-v1")
	if m.token != "" {
		creq.Header.Set("X-Waf-Token", m.token)
	}
	resp, err := m.client.Do(creq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("service answered %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var v verdict
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil {
		return nil, fmt.Errorf("bad verdict: %w", err)
	}
	return &v, nil
}

// headersOf returns Host first (when there is one), then the header names sorted (Go has already
// canonicalised them), values in received order (docs/protocol.md).
func headersOf(req *http.Request) [][]string {
	h := req.Header
	// Go moves Transfer-Encoding out of the header map (and drops Content-Length
	// when it is chunked): put it back, or CRS sees a body with neither header.
	if len(req.TransferEncoding) > 0 && len(h.Values("Transfer-Encoding")) == 0 {
		h = h.Clone()
		h["Transfer-Encoding"] = []string{strings.Join(req.TransferEncoding, ", ")}
	}
	names := make([]string, 0, len(h))
	n := 1
	for k, vs := range h {
		names = append(names, k)
		n += len(vs)
	}
	sort.Strings(names)
	out := make([][]string, 0, n)
	if req.Host != "" { // an absent Host (HTTP/1.0) must stay absent, not become an empty one
		out = append(out, []string{"Host", req.Host})
	}
	for _, k := range names {
		for _, v := range h[k] {
			out = append(out, []string{k, v})
		}
	}
	return out
}

func serverOf(req *http.Request) server {
	s := server{Host: req.Host, TLS: req.TLS != nil, Port: 80}
	if s.TLS {
		s.Port = 443
	}
	if _, p, err := net.SplitHostPort(req.Host); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			s.Port = n
		}
	}
	return s
}

func (m *Modsec) clientPeer(req *http.Request) peer {
	host, port, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	p := peer{IP: host}
	p.Port, _ = strconv.Atoi(port)
	if m.ipHeader == "" {
		return p
	}
	var hops []string
	for _, v := range req.Header.Values(m.ipHeader) {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hops = append(hops, h)
			}
		}
	}
	if i := len(hops) - m.cfg.ClientIPHops; i >= 0 && net.ParseIP(hops[i]) != nil {
		return peer{IP: hops[i]}
	}
	return p
}

func (m *Modsec) deny(rw http.ResponseWriter, id string, status int) {
	switch m.cfg.DenyBody {
	case "json":
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		b, _ := json.Marshal(map[string]string{"error": "request blocked", "id": id})
		_, _ = rw.Write(b)
	case "html":
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.WriteHeader(status)
		_, _ = fmt.Fprintf(rw, "<!doctype html><title>Request blocked</title><h1>Request blocked</h1><p>Reference: %s</p>\n", htmlEscape(id))
	default:
		rw.WriteHeader(status)
	}
}

// logFailure reports check failures at most once every 10 seconds.
func (m *Modsec) logFailure(err error) {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	if time.Since(m.lastLog) < 10*time.Second {
		return
	}
	m.lastLog = time.Now()
	_, _ = fmt.Fprintf(os.Stderr, "traefik-modsec %s: check failed (failMode=%s): %v\n", m.name, m.cfg.FailMode, err)
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b)
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}
