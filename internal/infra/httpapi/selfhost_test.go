package httpapi //nolint:testpackage // tests unexported loaders and routes.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasadizo-net/check/internal/infra/config"
)

const (
	wildcardName = "*.apps.example.org"
	safeName     = "safe.example.org"
)

// selfSigned returns a PEM certificate and key for names.
func selfSigned(t *testing.T, names ...string) ([]byte, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{ //nolint:exhaustruct_v5 // a test certificate.
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0]}, //nolint:exhaustruct_v5 // only the name matters.
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), //nolint:exhaustruct_v5 // no headers.
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}) //nolint:exhaustruct_v5 // no headers.
}

// writeACME writes an acme.json in Traefik's shape with one certificate per
// entry of certs (main name first, then SANs).
func writeACME(t *testing.T, certs ...[]string) string {
	t.Helper()

	type entry struct {
		Domain      map[string]any `json:"domain"`
		Certificate string         `json:"certificate"`
		Key         string         `json:"key"`
		Store       string         `json:"Store"`
	}

	entries := make([]entry, 0, len(certs))

	for _, names := range certs {
		c, k := selfSigned(t, names...)
		entries = append(entries, entry{
			Domain:      map[string]any{"main": names[0], "sans": names[1:]},
			Certificate: base64.StdEncoding.EncodeToString(c),
			Key:         base64.StdEncoding.EncodeToString(k),
			Store:       "default",
		})
	}

	data, err := json.Marshal(map[string]any{
		"letsencrypt": map[string]any{"Account": map[string]any{}, "Certificates": entries},
	})
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "acme.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestACMELoaderPicksTheCertificateByName(t *testing.T) {
	t.Parallel()

	path := writeACME(t, []string{safeName}, []string{wildcardName, "apps.example.org"})

	l, err := newACMELoader(path, safeName)
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]string{
		safeName:              safeName,
		"SAFE.example.org":    safeName,
		"x.apps.example.org":  "*.apps.example.org",
		"apps.example.org":    "*.apps.example.org",
		"":                    safeName,
		"unknown.example.org": "",
	} {
		cert, err := l.get(&tls.ClientHelloInfo{ServerName: name}) //nolint:exhaustruct_v5 // only the name matters.

		if want == "" {
			if err == nil {
				t.Errorf("%q: got a certificate, want none", name)
			}

			continue
		}

		if err != nil || !leafNamed(t, cert, want) {
			t.Errorf("%q: got %v, want %s", name, err, want)
		}
	}
}

func leafNamed(t *testing.T, cert *tls.Certificate, name string) bool {
	t.Helper()

	leaf, err := x509.ParseCertificate(cert.Certificate[0])

	return err == nil && leaf.Subject.CommonName == name
}

func TestACMELoaderSkipsABrokenEntry(t *testing.T) {
	t.Parallel()

	broken := `{"le":{"Certificates":[{"domain":{"main":"bad.example"},"certificate":"%%%","key":"%%%"}]}}`

	byName, err := parseACME([]byte(broken))
	if err != nil || len(byName) != 0 {
		t.Errorf("got %v, %v", byName, err)
	}

	if _, err := parseACME([]byte("not json")); err == nil {
		t.Error("broken JSON was accepted")
	}
}

func TestServedPagePointsAtItsOwnOrigin(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.HTTP.ServePage = true

	s, err := New(cfg, nil, nil, nil, "test")
	if err != nil {
		t.Fatal(err)
	}

	// The main listener's own TLS leaves r.TLS unset: the certificate decides.
	s.certs = &certLoader{} //nolint:exhaustruct_v5 // only its presence matters here.
	h := s.handler(false)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://safe.example.org:8444/config.js", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if !strings.Contains(w.Body.String(), `backend: "https://safe.example.org:8444"`) {
		t.Errorf("config.js = %q", w.Body.String())
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<html") {
		t.Errorf("/ = %d", w.Code)
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/health", nil))

	if w.Code != http.StatusOK {
		t.Errorf("/api/health = %d next to the page", w.Code)
	}
}

func TestConfigRefusesAStrangeHost(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.HTTP.ServePage = true

	s, err := New(cfg, nil, nil, nil, "test")
	if err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/config.js", nil)
	r.Host = `x"};alert(1)//`
	w := httptest.NewRecorder()
	s.handler(false).ServeHTTP(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("got %d for a host with script in it", w.Code)
	}
}

func TestSameHost(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		origin, host string
		want         bool
	}{
		{"https://safe.example.org:8444", "safe.example.org:8445", true},
		{"https://safe.example.org", "SAFE.example.org", true},
		{"https://evil.example", "safe.example.org:8445", false},
		{"https://[2001:db8::1]:8444", "[2001:db8::1]:8445", true},
		{"not a url", "safe.example.org", false},
	} {
		if got := sameHost(c.origin, c.host); got != c.want {
			t.Errorf("sameHost(%q, %q) = %v", c.origin, c.host, got)
		}
	}
}
