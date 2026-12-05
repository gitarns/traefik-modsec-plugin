package modsec

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeService decodes frames like the real service and answers a canned verdict.
type fakeService struct {
	mu      sync.Mutex
	calls   int
	meta    checkMeta
	body    []byte
	token   string
	status  int           // HTTP status to answer; 200 by default
	verdict string        // JSON verdict
	delay   time.Duration // before answering
	srv     *httptest.Server
}

func newFake(t *testing.T, verdictJSON string) *fakeService {
	f := &fakeService{status: http.StatusOK, verdict: verdictJSON}
	f.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		frame, _ := io.ReadAll(req.Body)
		f.mu.Lock()
		f.calls++
		f.token = req.Header.Get("X-Waf-Token")
		if req.URL.Path != "/v1/check" || req.Header.Get("Content-Type") != "application/x-waf-check-v1" || len(frame) < 4 {
			f.mu.Unlock()
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		n := binary.BigEndian.Uint32(frame[:4])
		f.meta = checkMeta{}
		if err := json.Unmarshal(frame[4:4+n], &f.meta); err != nil {
			t.Errorf("metadata: %v", err)
		}
		f.body = append([]byte(nil), frame[4+n:]...)
		status, verdict, delay := f.status, f.verdict, f.delay
		f.mu.Unlock()
		time.Sleep(delay)
		rw.WriteHeader(status)
		_, _ = io.WriteString(rw, verdict)
	}))
	t.Cleanup(func() { f.srv.Close() }) // closure: Yaegi mistypes method values
	return f
}

const (
	allowJSON  = `{"action":"allow","status":0,"tx":"x","score":{"inbound":0,"threshold":5},"rules":[],"us":10}`
	denyJSON   = `{"action":"deny","status":403,"tx":"x","score":{"inbound":10,"threshold":5},"rules":[{"id":"942100"}],"us":10}`
	detectJSON = `{"action":"detect","status":403,"tx":"x","score":{"inbound":10,"threshold":5},"rules":[],"us":10}`
)

// backend records what reached it.
type backend struct {
	called bool
	body   []byte
	header http.Header
}

func (b *backend) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	b.called = true
	b.body, _ = io.ReadAll(req.Body)
	b.header = req.Header.Clone()
	rw.WriteHeader(http.StatusOK)
}

func setup(t *testing.T, f *fakeService, mutate func(*Config)) (http.Handler, *backend) {
	t.Helper()
	c := CreateConfig()
	c.ServiceURL = f.srv.URL
	if mutate != nil {
		mutate(c)
	}
	b := &backend{}
	h, err := New(context.Background(), b, c, "waf")
	if err != nil {
		t.Fatal(err)
	}
	return h, b
}

func do(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNewValidatesConfig(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	cases := map[string]func(*Config){
		"no service url":     func(c *Config) { c.ServiceURL = "" },
		"bad fail mode":      func(c *Config) { c.FailMode = "maybe" },
		"bad body overflow":  func(c *Config) { c.BodyOverflow = "drop" },
		"bad deny body":      func(c *Config) { c.DenyBody = "xml" },
		"bad ip source":      func(c *Config) { c.ClientIPSource = "cookie" },
		"zero timeout":       func(c *Config) { c.TimeoutMs = 0 },
		"missing token file": func(c *Config) { c.TokenFile = "/does/not/exist" },
	}
	for name, mutate := range cases {
		c := CreateConfig()
		c.ServiceURL = "http://waf:8080"
		mutate(c)
		if _, err := New(context.Background(), next, c, "waf"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestAllowSendsTheRequestAsSpecified(t *testing.T) {
	f := newFake(t, allowJSON)
	h, b := setup(t, f, func(c *Config) { c.Policy = "api" })

	req := httptest.NewRequest(http.MethodPost, "/v1/chat?stream=true&q=a%20b", strings.NewReader(`{"a":1}`))
	req.Host = "api.example:8443"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add("Cookie", "a=1")
	req.Header.Add("Cookie", "b=2")
	req.Header.Set("X-Request-Id", "req-7")
	req.RemoteAddr = "203.0.113.9:41000"
	rec := do(h, req)

	if rec.Code != http.StatusOK || !b.called {
		t.Fatalf("backend not reached: %d", rec.Code)
	}
	if string(b.body) != `{"a":1}` {
		t.Fatalf("backend body %q", b.body)
	}
	m := f.meta
	if m.V != 1 || m.ID != "req-7" || m.Policy != "api" || m.Method != "POST" || m.Proto != "HTTP/1.1" {
		t.Fatalf("meta %+v", m)
	}
	if m.URI != "/v1/chat?stream=true&q=a%20b" {
		t.Fatalf("uri %q", m.URI)
	}
	if m.Client.IP != "203.0.113.9" || m.Client.Port != 41000 {
		t.Fatalf("client %+v", m.Client)
	}
	if m.Server.Host != "api.example:8443" || m.Server.Port != 8443 || m.Server.TLS {
		t.Fatalf("server %+v", m.Server)
	}
	want := [][]string{
		{"Host", "api.example:8443"},
		{"Content-Type", "application/json"},
		{"Cookie", "a=1"},
		{"Cookie", "b=2"},
		{"X-Request-Id", "req-7"},
	}
	if len(m.Headers) != len(want) {
		t.Fatalf("headers %v", m.Headers)
	}
	for i := range want {
		if m.Headers[i][0] != want[i][0] || m.Headers[i][1] != want[i][1] {
			t.Fatalf("headers %v, want %v", m.Headers, want)
		}
	}
	if string(f.body) != `{"a":1}` || m.Body.Inspected != 7 || m.Body.Truncated || m.Body.Length == nil || *m.Body.Length != 7 {
		t.Fatalf("body %q %+v", f.body, m.Body)
	}
}

func TestTransferEncodingIsSent(t *testing.T) {
	f := newFake(t, allowJSON)
	h, _ := setup(t, f, nil)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("foo=bar"))
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"} // what Go's server leaves for a chunked request
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	do(h, req)
	var te string
	for _, kv := range f.meta.Headers {
		if kv[0] == "Transfer-Encoding" {
			te = kv[1]
		}
	}
	if te != "chunked" {
		t.Fatalf("Transfer-Encoding not sent: %v", f.meta.Headers)
	}
}

func TestAbsentHostStaysAbsent(t *testing.T) {
	f := newFake(t, allowJSON)
	h, _ := setup(t, f, nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "" // HTTP/1.0 without Host
	req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/1.0", 1, 0
	do(h, req)
	for _, kv := range f.meta.Headers {
		if kv[0] == "Host" {
			t.Fatalf("sent a Host header for a request without one: %v", f.meta.Headers)
		}
	}
}

func TestRequestIDIsGeneratedAndForwarded(t *testing.T) {
	f := newFake(t, allowJSON)
	h, b := setup(t, f, nil)
	do(h, httptest.NewRequest(http.MethodGet, "/", nil))
	id := b.header.Get("X-Request-Id")
	if len(id) != 32 || f.meta.ID != id {
		t.Fatalf("id %q, sent %q", id, f.meta.ID)
	}
	for _, kv := range f.meta.Headers {
		if kv[0] == "X-Request-Id" {
			t.Fatal("generated id was inspected as a client header")
		}
	}
}

func TestDeny(t *testing.T) {
	f := newFake(t, denyJSON)
	h, b := setup(t, f, nil)
	req := httptest.NewRequest(http.MethodGet, "/items?id=1", nil)
	req.Header.Set("X-Request-Id", "req-9")
	rec := do(h, req)
	if b.called {
		t.Fatal("backend reached on deny")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"id":"req-9"`) || strings.Contains(body, "942100") {
		t.Fatalf("deny body %q (must carry the id, never rule details)", body)
	}

	h2, _ := setup(t, f, func(c *Config) { c.DenyBody = "html" })
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Request-Id", "<script>")
	rec = do(h2, req)
	if !strings.Contains(rec.Body.String(), "&lt;script&gt;") {
		t.Fatalf("html deny body not escaped: %q", rec.Body.String())
	}
}

func TestDetectPassesAndForwardsScore(t *testing.T) {
	f := newFake(t, detectJSON)
	h, b := setup(t, f, func(c *Config) { c.ForwardScoreHeader = "X-Waf-Score" })
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Waf-Score", "0/5") // spoofed by the client
	rec := do(h, req)
	if rec.Code != http.StatusOK || !b.called {
		t.Fatalf("detect must pass: %d", rec.Code)
	}
	if got := b.header.Get("X-Waf-Score"); got != "10/5" {
		t.Fatalf("score header %q", got)
	}
	for _, kv := range f.meta.Headers {
		if kv[0] == "X-Waf-Score" {
			t.Fatal("client-supplied score header was inspected/forwarded")
		}
	}
}

func TestBodyOverflow(t *testing.T) {
	big := strings.Repeat("x", 2000)
	cases := []struct {
		mode          string
		chunked       bool
		wantStatus    int
		wantInspected int
		wantTrunc     bool
		wantCall      bool
	}{
		{"truncate", false, 200, 1000, true, true},
		{"truncate", true, 200, 1000, true, true},
		{"skip", false, 200, 0, true, true},
		{"skip", true, 200, 0, true, true},
		{"reject", false, 413, 0, false, false},
		{"reject", true, 413, 0, false, false},
	}
	for _, tc := range cases {
		f := newFake(t, allowJSON)
		h, b := setup(t, f, func(c *Config) { c.MaxBodyBytes = 1000; c.BodyOverflow = tc.mode })
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(big))
		if tc.chunked {
			req.ContentLength = -1 // unknown length: decided after reading
		}
		rec := do(h, req)
		name := tc.mode
		if tc.chunked {
			name += "/chunked"
		}
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s: status %d", name, rec.Code)
		}
		if (f.calls > 0) != tc.wantCall {
			t.Fatalf("%s: service calls %d", name, f.calls)
		}
		if tc.wantCall {
			if len(f.body) != tc.wantInspected || int(f.meta.Body.Inspected) != tc.wantInspected || f.meta.Body.Truncated != tc.wantTrunc {
				t.Fatalf("%s: sent %d bytes, meta %+v", name, len(f.body), f.meta.Body)
			}
			if string(b.body) != big {
				t.Fatalf("%s: backend got %d bytes, want the full %d", name, len(b.body), len(big))
			}
		}
	}
}

func TestSkips(t *testing.T) {
	f := newFake(t, denyJSON)
	h, b := setup(t, f, func(c *Config) {
		c.SkipPaths = []string{"/healthz"}
		c.SkipMethods = []string{"OPTIONS"}
	})
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/healthz/live", nil),
		httptest.NewRequest(http.MethodOptions, "/api", nil),
	} {
		b.called = false
		if rec := do(h, req); rec.Code != 200 || !b.called {
			t.Fatalf("%s %s not skipped", req.Method, req.URL.Path)
		}
	}
	if f.calls != 0 {
		t.Fatalf("service called %d times", f.calls)
	}

	f2 := newFake(t, allowJSON)
	h2, b2 := setup(t, f2, func(c *Config) { c.SkipContentTypes = []string{"multipart/"} })
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("--b\r\n..."))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	do(h2, req)
	if f2.calls != 1 || len(f2.body) != 0 || !f2.meta.Body.Truncated || string(b2.body) != "--b\r\n..." {
		t.Fatalf("content-type skip: calls %d, sent %q, meta %+v, backend %q", f2.calls, f2.body, f2.meta.Body, b2.body)
	}
}

func TestFailModes(t *testing.T) {
	type tc struct {
		name   string
		break_ func(*fakeService)
	}
	failures := []tc{
		{"500", func(f *fakeService) { f.status = 500 }},
		{"503 overloaded", func(f *fakeService) { f.status = 503 }},
		{"bad verdict", func(f *fakeService) { f.verdict = "not json" }},
		{"timeout", func(f *fakeService) { f.delay = 300 * time.Millisecond }},
		{"unreachable", func(f *fakeService) { f.srv.Close() }},
	}
	for _, failure := range failures {
		for _, mode := range []string{"open", "closed"} {
			f := newFake(t, denyJSON)
			failure.break_(f)
			h, b := setup(t, f, func(c *Config) { c.FailMode = mode; c.TimeoutMs = 100 })
			start := time.Now()
			rec := do(h, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("body")))
			if took := time.Since(start); took > 250*time.Millisecond {
				t.Fatalf("%s/%s: took %v, timeout is 100ms", failure.name, mode, took)
			}
			switch mode {
			case "open":
				if rec.Code != 200 || !b.called || string(b.body) != "body" {
					t.Fatalf("%s/open: status %d, backend %v %q", failure.name, rec.Code, b.called, b.body)
				}
			case "closed":
				if rec.Code != 503 || b.called {
					t.Fatalf("%s/closed: status %d, backend %v", failure.name, rec.Code, b.called)
				}
			}
		}
	}
}

func TestToken(t *testing.T) {
	f := newFake(t, allowJSON)
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := setup(t, f, func(c *Config) { c.TokenFile = path })
	do(h, httptest.NewRequest(http.MethodGet, "/", nil))
	if f.token != "s3cret" {
		t.Fatalf("token %q", f.token)
	}
}

func TestClientIPFromHeader(t *testing.T) {
	f := newFake(t, allowJSON)
	cases := []struct {
		hops int
		xff  []string
		want string
	}{
		{1, []string{"198.51.100.1, 10.0.0.2"}, "10.0.0.2"},
		{2, []string{"198.51.100.1, 10.0.0.2"}, "198.51.100.1"},
		{2, []string{"198.51.100.1", "10.0.0.2"}, "198.51.100.1"},
		{3, []string{"198.51.100.1, 10.0.0.2"}, "192.0.2.1"}, // not enough hops: remote address
		{1, []string{"garbage"}, "192.0.2.1"},
	}
	for _, c := range cases {
		h, _ := setup(t, f, func(cfg *Config) { cfg.ClientIPSource = "header:X-Forwarded-For"; cfg.ClientIPHops = c.hops })
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		for _, v := range c.xff {
			req.Header.Add("X-Forwarded-For", v)
		}
		do(h, req)
		if f.meta.Client.IP != c.want {
			t.Fatalf("hops %d, %v: got %s, want %s", c.hops, c.xff, f.meta.Client.IP, c.want)
		}
	}
}
