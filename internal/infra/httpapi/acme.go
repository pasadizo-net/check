package httpapi

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// errNoCertificate is returned when acme.json has no certificate for a name.
var errNoCertificate = errors.New("no certificate in acme.json")

// acmeFile is the part of Traefik's acme.json that holds certificates: one
// entry per certificate resolver, each with its certificates, whose PEM data
// is base64-encoded.
type acmeFile map[string]struct {
	Certificates []struct {
		Domain struct {
			Main string   `json:"main"`
			SANs []string `json:"sans"`
		} `json:"domain"`
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
	} `json:"Certificates"`
}

// acmeLoader serves the certificates Traefik keeps in an acme.json, picked by
// the name the client asks for, and reloads them when the file changes. So a
// backend next to Traefik needs no certificate of its own: Traefik obtains and
// renews it, for example when a router for the backend's name exists.
type acmeLoader struct {
	path string
	// fallback is the name used when the client sends no SNI.
	fallback string

	mu      sync.Mutex
	byName  map[string]*tls.Certificate
	modTime time.Time
	checked time.Time
}

func newACMELoader(path, fallback string) (*acmeLoader, error) {
	l := &acmeLoader{
		path:     path,
		fallback: strings.ToLower(fallback),
		mu:       sync.Mutex{},
		byName:   nil,
		modTime:  time.Time{},
		checked:  time.Time{},
	}

	if err := l.reload(); err != nil {
		return nil, err
	}

	return l, nil
}

func (l *acmeLoader) reload() error {
	st, err := os.Stat(l.path)
	if err != nil {
		return fmt.Errorf("acme.json: %w", err)
	}

	data, err := os.ReadFile(l.path)
	if err != nil {
		return fmt.Errorf("acme.json: %w", err)
	}

	byName, err := parseACME(data)
	if err != nil {
		return err
	}

	l.byName = byName
	l.modTime = st.ModTime()

	return nil
}

// parseACME returns every certificate in an acme.json, by each of its names
// in lower case. A certificate that does not decode is skipped.
func parseACME(data []byte) (map[string]*tls.Certificate, error) {
	var f acmeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("acme.json: %w", err)
	}

	byName := map[string]*tls.Certificate{}

	for _, resolver := range f {
		for _, c := range resolver.Certificates {
			certPEM, err1 := base64.StdEncoding.DecodeString(c.Certificate)
			keyPEM, err2 := base64.StdEncoding.DecodeString(c.Key)

			if err1 != nil || err2 != nil {
				continue
			}

			cert, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				continue
			}

			for _, name := range append([]string{c.Domain.Main}, c.Domain.SANs...) {
				if name != "" {
					byName[strings.ToLower(name)] = &cert
				}
			}
		}
	}

	return byName, nil
}

func (l *acmeLoader) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now := time.Now(); now.Sub(l.checked) > certCheckInterval {
		l.checked = now

		if st, err := os.Stat(l.path); err == nil && !st.ModTime().Equal(l.modTime) {
			// keep serving the old certificates if the file is half-written.
			_ = l.reload()
		}
	}

	name := l.fallback
	if hello != nil && hello.ServerName != "" {
		name = strings.ToLower(hello.ServerName)
	}

	if cert, ok := l.byName[name]; ok {
		return cert, nil
	}

	if i := strings.IndexByte(name, '.'); i > 0 {
		if cert, ok := l.byName["*"+name[i:]]; ok {
			return cert, nil
		}
	}

	return nil, fmt.Errorf("%w for %q", errNoCertificate, name)
}
