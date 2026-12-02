// Package httpapi is the backend's HTTP API. It runs the main HTTPS listener,
// the HTTP/3 test origin (TCP and QUIC), and serves the JSON that the page
// reads.
package httpapi

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/pasadizo-net/check/internal/domain/fingerprint"
	"github.com/pasadizo-net/check/internal/infra/capture"
	"github.com/pasadizo-net/check/internal/infra/config"
	"github.com/pasadizo-net/check/internal/infra/dnsleak"
	"github.com/pasadizo-net/check/internal/infra/geo"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme"
)

const helloTTL = time.Minute

// Server is the HTTP side of the backend.
type Server struct {
	cfg     config.Config
	geo     *geo.Resolver
	dns     *dnsleak.Server
	logger  *slog.Logger
	version string
	certs   certSource
	// autocert is true when certs gets its certificate from Let's Encrypt
	// (TLS-ALPN-01), so the main listener must offer the ACME ALPN.
	autocert bool

	// quicHellos keeps the ClientHello of QUIC handshakes in progress, by
	// remote address, until the HTTP/3 connection context picks it up.
	quicHellos sync.Map
}

type pendingHello struct {
	hello *fingerprint.Hello
	at    time.Time
}

// New returns a server. geoResolver and dnsServer may be nil.
func New(cfg config.Config, geoResolver *geo.Resolver, dnsServer *dnsleak.Server,
	logger *slog.Logger, version string,
) (*Server, error) {
	s := &Server{
		cfg:        cfg,
		geo:        geoResolver,
		dns:        dnsServer,
		logger:     logger,
		version:    version,
		certs:      nil,
		autocert:   false,
		quicHellos: sync.Map{},
	}

	switch {
	case len(cfg.HTTP.Autocert.Domains) > 0:
		s.certs = newAutocert(cfg.HTTP.Autocert)
		s.autocert = true
	case cfg.HTTP.ACMEJSON != "":
		certs, err := newACMELoader(cfg.HTTP.ACMEJSON, cfg.HTTP.ACMEDomain)
		if err != nil {
			return nil, err
		}

		s.certs = certs
	case cfg.TLSEnabled():
		certs, err := newCertLoader(cfg.HTTP.CertFile, cfg.HTTP.KeyFile)
		if err != nil {
			return nil, err
		}

		s.certs = certs
	}

	return s, nil
}

type job struct {
	name string
	run  func(context.Context) error
}

// Run serves until ctx is done or a listener fails.
func (s *Server) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs, err := s.jobs(ctx)
	if err != nil {
		return err
	}

	errc := make(chan error, len(jobs))

	for _, j := range jobs {
		s.logger.InfoContext(ctx, "starting", "listener", j.name)

		go func() {
			if err := j.run(ctx); err != nil {
				errc <- fmt.Errorf("%s: %w", j.name, err)

				return
			}

			errc <- nil
		}()
	}

	var first error

	for range jobs {
		if err := <-errc; err != nil && first == nil {
			first = err

			cancel()
		}
	}

	return first
}

// jobs opens the TCP listeners (so that a busy port fails at start) and
// returns everything Run has to keep running.
func (s *Server) jobs(ctx context.Context) ([]job, error) {
	mainLn, err := capture.Listen(ctx, s.cfg.HTTP.Listen)
	if err != nil {
		return nil, fmt.Errorf("main listener: %w", err)
	}

	scheme := "https "
	if s.certs == nil {
		scheme = "http (plaintext) "
	}

	proxies, err := s.cfg.ProxyPrefixes()
	if err != nil {
		_ = mainLn.Close()

		return nil, err //nolint:wrapcheck // config.Validate's own error.
	}

	mainConf := s.tlsConfig()
	if mainConf != nil && s.autocert {
		mainConf.NextProtos = append(mainConf.NextProtos, acme.ALPNProto)
	}

	jobs := []job{{
		name: scheme + s.cfg.HTTP.Listen,
		run: func(ctx context.Context) error {
			return capture.NewAcceptor(mainConf, false, s.handler(false), s.logger).WithProxyFrom(proxies).Serve(ctx, mainLn)
		},
	}}

	if s.h3Enabled() {
		auxLn, err := capture.Listen(ctx, s.cfg.HTTP3.Listen)
		if err != nil {
			_ = mainLn.Close()

			return nil, fmt.Errorf("http3 bootstrap listener: %w", err)
		}

		jobs = append(jobs,
			job{name: "http3 bootstrap " + s.cfg.HTTP3.Listen, run: func(ctx context.Context) error {
				return capture.NewAcceptor(s.tlsConfig(), true, s.handler(true), s.logger).Serve(ctx, auxLn)
			}},
			job{name: "http3 " + s.cfg.HTTP3.Listen, run: s.runHTTP3},
			job{name: "hello janitor", run: s.helloJanitor},
		)
	}

	if s.dns != nil {
		jobs = append(jobs, job{name: "dns " + s.cfg.DNS.Listen, run: s.dns.Run})
	}

	return jobs, nil
}

func (s *Server) tlsConfig() *tls.Config {
	if s.certs == nil {
		return nil
	}

	// TLS 1.0 is accepted on purpose: seeing what old clients send is the point.
	return &tls.Config{ //nolint:exhaustruct_v5,gosec // library defaults for the rest; see above for MinVersion.
		MinVersion:     tls.VersionTLS10,
		GetCertificate: s.certs.get,
		NextProtos:     []string{"h2", "http/1.1"},
	}
}

func (s *Server) h3Enabled() bool { return s.cfg.HTTP3.Enabled && s.certs != nil }

func (s *Server) runHTTP3(ctx context.Context) error {
	conf := s.tlsConfig()
	conf.NextProtos = []string{http3.NextProtoH3}
	conf.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if h.Conn != nil {
			s.quicHellos.Store(h.Conn.RemoteAddr().String(), pendingHello{
				hello: capture.HelloFromInfo(h, true),
				at:    time.Now(),
			})
		}

		return nil, nil //nolint:nilnil // nil config means "use the current one".
	}

	srv := &http3.Server{ //nolint:exhaustruct_v5 // library defaults for the rest.
		Addr:      s.cfg.HTTP3.Listen,
		TLSConfig: conf,
		Handler:   s.handler(true),
		ConnContext: func(ctx context.Context, qc *quic.Conn) context.Context {
			var hello *fingerprint.Hello
			if v, ok := s.quicHellos.LoadAndDelete(qc.RemoteAddr().String()); ok {
				if p, ok := v.(pendingHello); ok {
					hello = p.hello
				}
			}

			return capture.WithConn(ctx, capture.NewQUICConn(qc, hello))
		},
	}

	go func() {
		<-ctx.Done()

		_ = srv.Close()
	}()

	err := srv.ListenAndServe()
	if ctx.Err() != nil || errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil //nolint:nilerr // closing on shutdown is not a failure.
	}

	return fmt.Errorf("http3: %w", err)
}

func (s *Server) helloJanitor(ctx context.Context) error {
	t := time.NewTicker(helloTTL)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-t.C:
			s.quicHellos.Range(func(k, v any) bool {
				if p, ok := v.(pendingHello); !ok || now.Sub(p.at) > helloTTL {
					s.quicHellos.Delete(k)
				}

				return true
			})
		}
	}
}

func (s *Server) originAllowed(origin, host string) (string, bool) {
	if s.certs == nil {
		return "*", true // development mode: plaintext and any origin.
	}

	if s.cfg.HTTP.ServePage && sameHost(origin, host) {
		return origin, true // the page this backend serves.
	}

	if slices.Contains(s.cfg.HTTP.AllowedOrigins, "*") {
		return "*", true
	}

	if slices.Contains(s.cfg.HTTP.AllowedOrigins, origin) {
		return origin, true
	}

	return "", false
}
