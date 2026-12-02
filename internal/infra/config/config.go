// Package config loads the backend configuration: hardcoded defaults, then a
// TOML file, then PASADIZO_CHECK_* environment variables.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/knadh/koanf/parsers/toml/v2"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/providers/structs"
	"github.com/knadh/koanf/v2"
)

// EnvPrefix is the prefix of environment overrides. A double underscore
// separates levels: PASADIZO_CHECK_HTTP__LISTEN sets http.listen.
const EnvPrefix = "PASADIZO_CHECK_"

// ErrInvalid is returned for a configuration whose values do not fit together.
var ErrInvalid = errors.New("invalid configuration")

// Config is the whole backend configuration.
type Config struct {
	Log       Log       `json:"log"       koanf:"log"`
	HTTP      HTTP      `json:"http"      koanf:"http"`
	HTTP3     HTTP3     `json:"http3"     koanf:"http3"`
	DNS       DNS       `json:"dns"       koanf:"dns"`
	Geo       Geo       `json:"geo"       koanf:"geo"`
	Endpoints Endpoints `json:"endpoints" koanf:"endpoints"`
}

// Log configures logging.
type Log struct {
	Level string `json:"level" koanf:"level"`
}

// HTTP configures the main HTTPS listener (TCP).
type HTTP struct {
	Listen string `json:"listen" koanf:"listen"`
	// CertFile and KeyFile hold the certificate. Without them the server
	// speaks plaintext HTTP/1.1, which is for local development only: no
	// TLS or HTTP/2 fingerprint is possible then.
	CertFile string `json:"cert_file" koanf:"cert_file"`
	KeyFile  string `json:"key_file"  koanf:"key_file"`
	// ACMEJSON reads the certificates from a Traefik acme.json instead of
	// cert_file and key_file, picked by the name the client asks for, so a
	// backend next to Traefik needs no certificate of its own. ACMEDomain is
	// the name used when a client sends no SNI.
	ACMEJSON   string `json:"acme_json"   koanf:"acme_json"`
	ACMEDomain string `json:"acme_domain" koanf:"acme_domain"`
	// ServePage serves the page itself at /, with a config.js that points it
	// at this backend, so one origin carries the page and the API.
	ServePage bool `json:"serve_page" koanf:"serve_page"`
	// ProxyProtocolFrom lists the networks of a TCP proxy in front of the main
	// listener (for example Traefik with TLS passthrough). A connection from
	// one of them must start with a PROXY protocol v1 or v2 header, whose
	// client address the backend then uses. The SYN and TCP_INFO of such a
	// connection are the proxy's, so they are not reported.
	ProxyProtocolFrom []string `json:"proxy_protocol_from" koanf:"proxy_protocol_from"`
	// Autocert gets the certificate from Let's Encrypt by itself (TLS-ALPN-01
	// on the main listener), instead of cert_file or acme_json.
	Autocert Autocert `json:"autocert" koanf:"autocert"`
	// AllowedOrigins lists the page origins that may read the API.
	AllowedOrigins []string `json:"allowed_origins" koanf:"allowed_origins"`
}

// Autocert configures certificates from Let's Encrypt. Domains turns it on.
type Autocert struct {
	Domains  []string `json:"domains"   koanf:"domains"`
	CacheDir string   `json:"cache_dir" koanf:"cache_dir"`
	Email    string   `json:"email"     koanf:"email"`
}

// HTTP3 configures the HTTP/3 test origin: TCP and UDP on the same port, on
// another port than the main listener so that the main origin stays on TCP
// (the RTT check needs that).
type HTTP3 struct {
	Enabled bool   `json:"enabled" koanf:"enabled"`
	Listen  string `json:"listen"  koanf:"listen"`
}

// DNS configures the authoritative server for the DNS leak test.
type DNS struct {
	Enabled bool   `json:"enabled" koanf:"enabled"`
	Listen  string `json:"listen"  koanf:"listen"`
	// Zone is delegated to this server, for example "leak.check.example.org".
	Zone string `json:"zone" koanf:"zone"`
	// IPv4 and IPv6 are this server's public addresses. Names under the zone
	// answer with them; v4.<zone> answers only A and v6.<zone> only AAAA.
	IPv4 string   `json:"ipv4" koanf:"ipv4"`
	IPv6 string   `json:"ipv6" koanf:"ipv6"`
	NS   []string `json:"ns"   koanf:"ns"`
}

// Geo points at MaxMind-format databases. One file can hold both kinds
// (IPinfo Lite does).
type Geo struct {
	CountryDB string `json:"country_db" koanf:"country_db"`
	ASNDB     string `json:"asn_db"     koanf:"asn_db"`
}

// Endpoints are public URLs that the page uses. Empty values are derived:
// IPv4/IPv6 from the DNS zone, HTTP3 from the request host and http3.listen.
type Endpoints struct {
	IPv4  string `json:"ipv4"  koanf:"ipv4"`
	IPv6  string `json:"ipv6"  koanf:"ipv6"`
	HTTP3 string `json:"http3" koanf:"http3"`
}

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		Log: Log{Level: "info"},
		HTTP: HTTP{
			Listen:            ":443",
			CertFile:          "",
			KeyFile:           "",
			ACMEJSON:          "",
			ACMEDomain:        "",
			ServePage:         false,
			ProxyProtocolFrom: nil,
			Autocert:          Autocert{Domains: nil, CacheDir: "/var/lib/pasadizo-check/autocert", Email: ""},
			AllowedOrigins:    []string{"https://pasadizo-net.github.io"},
		},
		HTTP3: HTTP3{Enabled: true, Listen: ":8443"},
		DNS:   DNS{Enabled: false, Listen: ":53", Zone: "", IPv4: "", IPv6: "", NS: nil},
		Geo:   Geo{CountryDB: "", ASNDB: ""},
		Endpoints: Endpoints{
			IPv4:  "",
			IPv6:  "",
			HTTP3: "",
		},
	}
}

// Load reads the configuration. path may be empty.
func Load(path string) (Config, error) {
	k := koanf.New(".")

	if err := k.Load(structs.Provider(Default(), "koanf"), nil); err != nil {
		return Config{}, fmt.Errorf("load defaults: %w", err)
	}

	if path != "" {
		if _, err := os.Stat(path); err != nil {
			return Config{}, fmt.Errorf("config file: %w", err)
		}

		if err := k.Load(file.Provider(path), toml.Parser()); err != nil {
			return Config{}, fmt.Errorf("load %s: %w", path, err)
		}
	}

	err := k.Load(env.Provider(".", env.Opt{
		Prefix: EnvPrefix,
		TransformFunc: func(key, val string) (string, any) {
			key = strings.ToLower(strings.TrimPrefix(key, EnvPrefix))

			return strings.ReplaceAll(key, "__", "."), val
		},
		EnvironFunc: nil,
	}), nil)
	if err != nil {
		return Config{}, fmt.Errorf("load environment: %w", err)
	}

	var cfg Config
	if err := k.Unmarshal("", &cfg); err != nil {
		return Config{}, fmt.Errorf("unmarshal: %w", err)
	}

	return cfg, cfg.Validate()
}

// Validate checks values that depend on each other.
func (c Config) Validate() error {
	var errs []error

	if (c.HTTP.CertFile == "") != (c.HTTP.KeyFile == "") {
		errs = append(errs, fmt.Errorf("%w: http.cert_file and http.key_file must be set together", ErrInvalid))
	}

	sources := 0

	for _, set := range []bool{c.HTTP.CertFile != "", c.HTTP.ACMEJSON != "", len(c.HTTP.Autocert.Domains) > 0} {
		if set {
			sources++
		}
	}

	if sources > 1 {
		errs = append(errs, fmt.Errorf("%w: http.cert_file, http.acme_json and http.autocert exclude each other", ErrInvalid))
	}

	if len(c.HTTP.Autocert.Domains) > 0 && c.HTTP.Autocert.CacheDir == "" {
		errs = append(errs, fmt.Errorf("%w: http.autocert.cache_dir is required", ErrInvalid))
	}

	if _, err := c.ProxyPrefixes(); err != nil {
		errs = append(errs, err)
	}

	if c.DNS.Enabled && c.DNS.Zone == "" {
		errs = append(errs, fmt.Errorf("%w: dns.zone is required when dns.enabled is true", ErrInvalid))
	}

	if c.DNS.Enabled && c.DNS.IPv4 == "" && c.DNS.IPv6 == "" {
		errs = append(errs, fmt.Errorf("%w: dns.ipv4 or dns.ipv6 is required when dns.enabled is true", ErrInvalid))
	}

	return errors.Join(errs...)
}

// TLSEnabled reports whether a certificate is configured.
func (c Config) TLSEnabled() bool {
	return c.HTTP.CertFile != "" || c.HTTP.ACMEJSON != "" || len(c.HTTP.Autocert.Domains) > 0
}

// ProxyPrefixes parses http.proxy_protocol_from; a bare address counts as a
// single host.
func (c Config) ProxyPrefixes() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(c.HTTP.ProxyProtocolFrom))

	for _, s := range c.HTTP.ProxyProtocolFrom {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())

			continue
		}

		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%w: http.proxy_protocol_from %q is not an address or a network", ErrInvalid, s)
		}

		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}

	return out, nil
}
