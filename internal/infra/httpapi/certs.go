package httpapi

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"
)

const certCheckInterval = time.Minute

// certSource gives the TLS handshake its certificate: files (certLoader) or a
// Traefik acme.json (acmeLoader).
type certSource interface {
	get(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
}

// certLoader serves a certificate from files and reloads it when the files
// change, so a renewal (certbot, acme.sh) needs no restart.
type certLoader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
	checked time.Time
}

func newCertLoader(certFile, keyFile string) (*certLoader, error) {
	l := &certLoader{
		certFile: certFile,
		keyFile:  keyFile,
		mu:       sync.Mutex{},
		cert:     nil,
		modTime:  time.Time{},
		checked:  time.Time{},
	}

	if err := l.reload(); err != nil {
		return nil, err
	}

	return l, nil
}

func (l *certLoader) reload() error {
	st, err := os.Stat(l.certFile)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}

	cert, err := tls.LoadX509KeyPair(l.certFile, l.keyFile)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}

	l.cert = &cert
	l.modTime = st.ModTime()

	return nil
}

func (l *certLoader) get(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now := time.Now(); now.Sub(l.checked) > certCheckInterval {
		l.checked = now

		if st, err := os.Stat(l.certFile); err == nil && !st.ModTime().Equal(l.modTime) {
			// keep serving the old certificate if the new pair is half-written.
			_ = l.reload()
		}
	}

	return l.cert, nil
}
