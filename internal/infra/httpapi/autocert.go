package httpapi

import (
	"crypto/tls"

	"golang.org/x/crypto/acme/autocert"

	"github.com/pasadizo-net/check/internal/infra/config"
)

// autocertSource gets the certificate from Let's Encrypt by itself, with the
// TLS-ALPN-01 challenge on the main listener, and renews it before it expires.
// It works behind a TCP proxy with TLS passthrough too, because the challenge
// is a TLS handshake for the name, which the proxy passes on.
type autocertSource struct {
	m *autocert.Manager
}

func newAutocert(cfg config.Autocert) *autocertSource {
	return &autocertSource{m: &autocert.Manager{ //nolint:exhaustruct_v5 // library defaults for the rest.
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.CacheDir),
		HostPolicy: autocert.HostWhitelist(cfg.Domains...),
		Email:      cfg.Email,
	}}
}

func (a *autocertSource) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return a.m.GetCertificate(hello) //nolint:wrapcheck // the TLS stack reports it.
}
