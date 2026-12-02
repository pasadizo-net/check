package capture

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/pires/go-proxyproto"
)

const (
	handshakeTimeout  = 10 * time.Second
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	shutdownTimeout   = 5 * time.Second
)

// Listen opens a TCP listener on addr. On Linux the kernel keeps the SYN of
// every accepted connection for Conn.SYN.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: listenControl} //nolint:exhaustruct_v5 // only Control is needed.

	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}

	return ln, nil
}

// Acceptor serves HTTP/1.1 and HTTP/2 on a listener and attaches a *Conn to
// the context of every request.
//
// The Acceptor does the TLS handshake itself, so that it can keep the
// ClientHello and the decrypted bytes. It then hands the decrypted connection
// to an http.Server that accepts HTTP/1.1 and prior-knowledge HTTP/2
// ("unencrypted" HTTP/2, which here only means that http.Server does not do
// the TLS part).
type Acceptor struct {
	tlsConf *tls.Config
	aux     bool
	logger  *slog.Logger
	// proxyFrom lists the TCP proxies whose connections start with a PROXY
	// protocol header.
	proxyFrom []netip.Prefix

	srv *http.Server
	ln  *chanListener
}

// NewAcceptor returns an Acceptor. With a nil tlsConf it serves plaintext,
// which is meant for local development only. aux marks the HTTP/3 bootstrap
// listener.
func NewAcceptor(tlsConf *tls.Config, aux bool, handler http.Handler, logger *slog.Logger) *Acceptor {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	return &Acceptor{
		tlsConf:   tlsConf,
		aux:       aux,
		logger:    logger,
		proxyFrom: nil,
		ln:        newChanListener(),
		srv: &http.Server{ //nolint:exhaustruct_v5 // defaults are fine for the rest.
			Handler:           handler,
			Protocols:         &protocols,
			ReadHeaderTimeout: readHeaderTimeout,
			IdleTimeout:       idleTimeout,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				if r, ok := c.(*Recorder); ok {
					return WithConn(ctx, r.Info())
				}

				return ctx
			},
		},
	}
}

// WithProxyFrom makes connections from these networks carry a PROXY protocol
// header (v1 or v2) before anything else; the header's client address then
// stands for the connection. A connection from anywhere else is served as it
// is.
func (a *Acceptor) WithProxyFrom(prefixes []netip.Prefix) *Acceptor {
	a.proxyFrom = prefixes

	return a
}

// unwrapProxy reads the PROXY protocol header of a connection from a
// configured proxy. It returns the connection to use, or nil when the header
// is missing, malformed or carries no client address (the caller closes it).
func unwrapProxy(c net.Conn) net.Conn {
	pc := proxyproto.NewConn(c,
		proxyproto.WithPolicy(proxyproto.REQUIRE),
		proxyproto.SetReadHeaderTimeout(handshakeTimeout))

	h := pc.ProxyHeader()
	if h == nil || h.Command != proxyproto.PROXY || h.SourceAddr == nil {
		return nil
	}

	return pc
}

// Serve accepts connections on ln until ctx is done.
func (a *Acceptor) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		err := a.srv.Serve(a.ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.logger.ErrorContext(ctx, "http server stopped", "error", err)
		}
	}()

	go func() {
		<-ctx.Done()

		_ = ln.Close()

		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()

		_ = a.srv.Shutdown(sctx)
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil //nolint:nilerr // the listener was closed on shutdown.
			}

			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}

			return fmt.Errorf("accept: %w", err)
		}

		go a.handle(ctx, c)
	}
}

// fromProxy reports whether addr belongs to a configured proxy.
func (a *Acceptor) fromProxy(addr net.Addr) bool {
	if len(a.proxyFrom) == 0 {
		return false
	}

	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}

	ip := ap.Addr().Unmap()

	for _, p := range a.proxyFrom {
		if p.Contains(ip) {
			return true
		}
	}

	return false
}

func (a *Acceptor) handle(ctx context.Context, c net.Conn) {
	info := newConn(a.aux)

	if a.fromProxy(c.RemoteAddr()) {
		// The SYN and TCP statistics would be the proxy's: keep neither.
		pc := unwrapProxy(c)
		if pc == nil {
			_ = c.Close()

			return
		}

		c = pc
		info.Proxied = true
	} else if tcp, ok := c.(*net.TCPConn); ok {
		info.tcp = tcp
		if syn, err := savedSYN(tcp); err == nil {
			info.syn = syn
		}
	}

	if a.tlsConf == nil {
		info.plain = newRecorder(c, info)
		a.ln.push(info.plain)

		return
	}

	cfg := a.tlsConf.Clone()
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		info.setHello(HelloFromInfo(h, false))

		return nil, nil //nolint:nilnil // nil config means "use the current one".
	}

	tc := tls.Server(c, cfg)

	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := tc.HandshakeContext(hctx)

	cancel()

	if err != nil {
		_ = c.Close()

		return
	}

	state := tc.ConnectionState()

	info.mu.Lock()
	info.tls = &state
	info.mu.Unlock()

	// A client that negotiated h2 starts with the HTTP/2 preface, which the
	// server recognizes; any other client speaks HTTP/1.1.
	info.plain = newRecorder(tc, info)
	a.ln.push(info.plain)
}

// chanListener is a net.Listener fed by Acceptor after the TLS handshake.
type chanListener struct {
	ch     chan net.Conn
	done   chan struct{}
	closer sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{}), closer: sync.Once{}}
}

// Accept waits for the next connection.
func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept.
func (l *chanListener) Close() error {
	l.closer.Do(func() { close(l.done) })

	return nil
}

// Addr returns a placeholder address.
func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{} } //nolint:exhaustruct_v5 // placeholder.

func (l *chanListener) push(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.done:
		_ = c.Close()
	}
}
