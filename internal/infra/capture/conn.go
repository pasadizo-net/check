// Package capture accepts client connections and keeps what each one shows
// about the client: the raw SYN, kernel TCP statistics, the TLS ClientHello,
// and the first plaintext bytes (for HTTP/2 and HTTP/1 header order).
package capture

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pasadizo-net/check/internal/domain/fingerprint"
	"github.com/quic-go/quic-go"
)

// recordLimit is how many plaintext bytes of each connection are kept. The
// HTTP/2 preface, SETTINGS and first HEADERS frame fit easily.
const recordLimit = 16 << 10

//nolint:gochecknoglobals // monotonic connection counter.
var connIDs atomic.Uint64

// Conn is what the server knows about one client connection.
type Conn struct {
	ID       uint64
	Accepted time.Time
	// Aux is true for connections to the HTTP/3 bootstrap listener.
	Aux bool
	// Proxied is true when the connection came through a TCP proxy (a PROXY
	// protocol header): its SYN and TCP statistics are the proxy's.
	Proxied bool

	tcp   *net.TCPConn
	syn   []byte
	plain *Recorder
	quic  *quic.Conn

	mu    sync.Mutex
	hello *fingerprint.Hello
	tls   *tls.ConnectionState
}

func newConn(aux bool) *Conn {
	// the other fields are set as the connection progresses.
	return &Conn{ID: connIDs.Add(1), Accepted: time.Now(), Aux: aux} //nolint:exhaustruct_v5 // see above.
}

// NewQUICConn wraps an HTTP/3 connection together with its ClientHello.
func NewQUICConn(qc *quic.Conn, hello *fingerprint.Hello) *Conn {
	c := newConn(true)
	c.quic = qc
	c.hello = hello
	state := qc.ConnectionState().TLS
	c.tls = &state

	return c
}

// Hello returns the parsed ClientHello, or nil for plaintext connections.
func (c *Conn) Hello() *fingerprint.Hello {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.hello
}

// TLS returns the negotiated TLS state, or nil.
func (c *Conn) TLS() *tls.ConnectionState {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.tls
}

// SYN returns the raw SYN packet (IP header first), or nil when the kernel did
// not save it.
func (c *Conn) SYN() []byte { return c.syn }

// Plain returns the first plaintext bytes the client sent, or nil.
func (c *Conn) Plain() []byte {
	if c.plain == nil {
		return nil
	}

	return c.plain.Snapshot()
}

// TCPStats reads the kernel's current statistics of the TCP connection.
func (c *Conn) TCPStats() (*TCPStats, error) {
	if c.tcp == nil {
		return nil, ErrUnsupported
	}

	return tcpStats(c.tcp)
}

// QUICStats returns the QUIC RTT estimates, or nil for TCP connections.
func (c *Conn) QUICStats() *quic.ConnectionStats {
	if c.quic == nil {
		return nil
	}

	s := c.quic.ConnectionStats()

	return &s
}

func (c *Conn) setHello(h *fingerprint.Hello) {
	c.mu.Lock()
	c.hello = h
	c.mu.Unlock()
}

type ctxKey struct{}

// WithConn returns ctx carrying c.
func WithConn(ctx context.Context, c *Conn) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// FromContext returns the connection stored in ctx, or nil.
func FromContext(ctx context.Context) *Conn {
	c, _ := ctx.Value(ctxKey{}).(*Conn)

	return c
}

// HelloFromInfo copies the fingerprint fields out of a crypto/tls ClientHelloInfo.
func HelloFromInfo(h *tls.ClientHelloInfo, isQUIC bool) *fingerprint.Hello {
	curves := make([]uint16, len(h.SupportedCurves))
	for i, c := range h.SupportedCurves {
		curves[i] = uint16(c)
	}

	sig := make([]uint16, len(h.SignatureSchemes))
	for i, s := range h.SignatureSchemes {
		sig[i] = uint16(s)
	}

	return &fingerprint.Hello{
		QUIC:       isQUIC,
		ServerName: h.ServerName,
		Versions:   append([]uint16(nil), h.SupportedVersions...),
		Ciphers:    append([]uint16(nil), h.CipherSuites...),
		Extensions: append([]uint16(nil), h.Extensions...),
		Curves:     curves,
		Points:     append([]uint8(nil), h.SupportedPoints...),
		SigAlgs:    sig,
		ALPN:       append([]string(nil), h.SupportedProtos...),
	}
}
