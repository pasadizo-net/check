package httpapi //nolint:testpackage // tests the unexported handler tree.

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pasadizo-net/check/internal/infra/config"
	"github.com/pasadizo-net/check/internal/infra/dnsleak"
)

func newTestServer(t *testing.T, withDNS bool) *Server {
	t.Helper()

	cfg := config.Default()
	logger := slog.New(slog.DiscardHandler)

	var dnsServer *dnsleak.Server
	if withDNS {
		dnsServer = dnsleak.New(dnsleak.Config{
			Listen: "127.0.0.1:0",
			Zone:   "leak.example.org",
			IPv4:   netip.MustParseAddr("192.0.2.1"),
			IPv6:   netip.MustParseAddr("2001:db8::1"),
			NS:     nil,
		}, logger)
	}

	s, err := New(cfg, nil, dnsServer, logger, "test")
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func get(t *testing.T, h http.Handler, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
	req.RemoteAddr = "198.51.100.7:40000"

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	return rec
}

//nolint:ireturn // T is a concrete response struct.
func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()

	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}

	return v
}

func TestHealthReportsFeaturesAndEndpoints(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, true)
	rec := get(t, s.handler(false), "/api/health", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}

	h := decode[healthResponse](t, rec)
	if h.Service != "pasadizo-check" || h.Status != "ok" {
		t.Fatalf("unexpected health: %+v", h)
	}

	// plaintext test server: no TLS, so no TLS, HTTP/2 or HTTP/3 checks.
	if h.Features.TLSFingerprint || h.Features.HTTP2 || h.Features.HTTP3 {
		t.Fatalf("plaintext server claims TLS features: %+v", h.Features)
	}

	if !h.Features.DNSLeak || h.DNSZone != "leak.example.org" {
		t.Fatalf("DNS not reported: %+v", h)
	}

	if h.Endpoints.IPv4 != "http://v4.leak.example.org" || h.Endpoints.IPv6 != "http://v6.leak.example.org" {
		t.Fatalf("endpoints = %+v", h.Endpoints)
	}
}

func TestCORSAndNoCache(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, false)
	rec := get(t, s.handler(false), "/api/ping", map[string]string{"Origin": "http://localhost:8000"})

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Allow-Origin = %q (plaintext mode allows any origin)", got)
	}

	if got := rec.Header().Get("Timing-Allow-Origin"); got != "*" {
		t.Fatalf("Timing-Allow-Origin = %q", got)
	}

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

func TestOriginAllowListWithTLS(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, false)
	s.certs = &certLoader{} //nolint:exhaustruct_v5 // only its presence matters here.

	if _, ok := s.originAllowed("https://evil.example", "check.example.org"); ok {
		t.Fatal("an unlisted origin was allowed")
	}

	page := "https://pasadizo-net.github.io"
	if o, ok := s.originAllowed(page, "check.example.org"); !ok || o != page {
		t.Fatalf("the default origin was refused: %q %v", o, ok)
	}
}

func TestAltSvcOnlyOnHTTP3Origin(t *testing.T) {
	t.Parallel()

	s := newTestServer(t, false)
	s.certs = &certLoader{} //nolint:exhaustruct_v5 // only its presence matters here.

	if got := get(t, s.handler(false), "/api/ping", nil).Header().Get("Alt-Svc"); got != "" {
		t.Fatalf("main origin advertises Alt-Svc %q; the latency check needs it to stay on TCP", got)
	}

	if got := get(t, s.handler(true), "/api/ping", nil).Header().Get("Alt-Svc"); got != `h3=":8443"; ma=86400` {
		t.Fatalf("HTTP/3 origin Alt-Svc = %q", got)
	}
}

func TestDNSTokenValidation(t *testing.T) {
	t.Parallel()

	noDNS := newTestServer(t, false).handler(false)
	if rec := get(t, noDNS, "/api/dns/0123456789abcdef", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("without DNS: status %d, want 404", rec.Code)
	}

	h := newTestServer(t, true).handler(false)

	if rec := get(t, h, "/api/dns/not-a-token", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad token: status %d, want 400", rec.Code)
	}

	rec := get(t, h, "/api/dns/0123456789abcdef", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("good token: status %d", rec.Code)
	}

	if d := decode[dnsResponse](t, rec); d.Token != "0123456789abcdef" || len(d.Queries) != 0 {
		t.Fatalf("unexpected: %+v", d)
	}
}

func TestInfoAndGeo(t *testing.T) {
	t.Parallel()

	h := newTestServer(t, false).handler(false)

	info := decode[infoResponse](t, get(t, h, "/api/info", map[string]string{"Via": "1.1 squid", "User-Agent": "x"}))
	if info.IP != "198.51.100.7" || info.IPVersion != 4 || info.Port != 40000 {
		t.Fatalf("address: %+v", info)
	}

	if len(info.ProxyHeaders) != 1 || info.ProxyHeaders[0].Name != "Via" {
		t.Fatalf("proxy headers = %+v", info.ProxyHeaders)
	}

	if rec := get(t, h, "/api/geo/not-an-ip", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("geo bad ip: %d", rec.Code)
	}

	const noGeo = "{\"geo\":null}\n"
	if rec := get(t, h, "/api/geo/192.0.2.1", nil); rec.Code != http.StatusOK || rec.Body.String() != noGeo {
		t.Fatalf("geo without database: %d %q", rec.Code, rec.Body.String())
	}
}

func TestDNSWaitLongPolls(t *testing.T) {
	t.Parallel()

	h := newTestServer(t, true).handler(false)

	if rec := get(t, h, "/api/dns/0123456789abcdef?wait=soon", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad wait: status %d, want 400", rec.Code)
	}

	if rec := get(t, h, "/api/dns/0123456789abcdef?wait=-1", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative wait: status %d, want 400", rec.Code)
	}

	start := time.Now()

	rec := get(t, h, "/api/dns/0123456789abcdef?wait=0.2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("wait: status %d", rec.Code)
	}

	if took := time.Since(start); took < 200*time.Millisecond || took > 3*time.Second {
		t.Fatalf("wait=0.2 took %s", took)
	}

	if d := decode[dnsResponse](t, rec); len(d.Queries) != 0 {
		t.Fatalf("unexpected: %+v", d)
	}
}

func TestDNSWaitIsCapped(t *testing.T) {
	t.Parallel()

	for v, want := range map[string]time.Duration{
		"":    0,
		"0":   0,
		"2.5": 2500 * time.Millisecond,
		"60":  maxDNSWait,
		"Inf": maxDNSWait,
	} {
		if got, ok := dnsWait(v); !ok || got != want {
			t.Errorf("dnsWait(%q) = %s, %v; want %s", v, got, ok, want)
		}
	}

	if _, ok := dnsWait("NaN"); ok {
		t.Error("NaN accepted")
	}
}

func TestErrorsAreJSONAndPrettyIsOptIn(t *testing.T) {
	t.Parallel()

	h := newTestServer(t, false).handler(false)

	rec := get(t, h, "/api/nope", nil)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("unknown endpoint: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}

	if e := decode[map[string]string](t, rec); e["error"] == "" {
		t.Fatalf("no error message: %q", rec.Body.String())
	}

	if body := get(t, h, "/api/ping", nil).Body.String(); strings.Contains(body, "\n ") {
		t.Fatalf("compact by default, got %q", body)
	}

	if body := get(t, h, "/api/ping?pretty", nil).Body.String(); !strings.Contains(body, "\n  \"conn_id\"") {
		t.Fatalf("?pretty does not indent: %q", body)
	}
}
