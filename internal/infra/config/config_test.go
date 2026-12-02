package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pasadizo-net/check/internal/infra/config"
)

func TestLoadFileThenEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.toml")

	content := `[http]
listen = ":9443"
[dns]
enabled = true
zone = "leak.example.org"
ipv4 = "192.0.2.1"
`

	err := os.WriteFile(path, []byte(content), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("PASADIZO_CHECK_HTTP3__LISTEN", ":7443")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.HTTP.Listen != ":9443" || cfg.HTTP3.Listen != ":7443" || cfg.DNS.Zone != "leak.example.org" {
		t.Fatalf("got %+v", cfg)
	}

	if cfg.HTTP.AllowedOrigins[0] != "https://pasadizo-net.github.io" {
		t.Fatalf("default origin lost: %v", cfg.HTTP.AllowedOrigins)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.HTTP.CertFile = "/only/cert"
	cfg.DNS.Enabled = true

	err := cfg.Validate()
	if !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}

	if err := config.Default().Validate(); err != nil {
		t.Fatalf("defaults must be valid: %v", err)
	}
}

func TestValidateRefusesTwoCertificateSources(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.HTTP.CertFile, cfg.HTTP.KeyFile, cfg.HTTP.ACMEJSON = "a.pem", "b.pem", "acme.json"

	if err := cfg.Validate(); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}

	cfg.HTTP.CertFile, cfg.HTTP.KeyFile = "", ""
	if err := cfg.Validate(); err != nil || !cfg.TLSEnabled() {
		t.Fatalf("acme_json alone: %v, TLS %v", err, cfg.TLSEnabled())
	}
}

func TestValidateAutocertAndProxies(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.HTTP.Autocert.Domains = []string{"safe.example.org"}

	if err := cfg.Validate(); err != nil || !cfg.TLSEnabled() {
		t.Fatalf("autocert alone: %v, TLS %v", err, cfg.TLSEnabled())
	}

	cfg.HTTP.ACMEJSON = "acme.json"
	if err := cfg.Validate(); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("autocert with acme_json: want ErrInvalid, got %v", err)
	}

	cfg.HTTP.ACMEJSON = ""
	cfg.HTTP.Autocert.CacheDir = ""
	if err := cfg.Validate(); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("autocert without a cache: want ErrInvalid, got %v", err)
	}

	cfg = config.Default()
	cfg.HTTP.ProxyProtocolFrom = []string{"10.0.1.0/24", "192.0.2.5"}

	p, err := cfg.ProxyPrefixes()
	if err != nil || len(p) != 2 || p[1].Bits() != 32 {
		t.Fatalf("proxies: %v %v", p, err)
	}

	cfg.HTTP.ProxyProtocolFrom = []string{"not-a-network"}
	if err := cfg.Validate(); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("bad proxy: want ErrInvalid, got %v", err)
	}
}
