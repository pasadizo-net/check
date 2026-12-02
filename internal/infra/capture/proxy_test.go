package capture_test

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"

	"github.com/pasadizo-net/check/internal/infra/capture"
)

type proxied struct {
	remote  string
	proxied bool
}

// startPlain serves plaintext HTTP on a local port, with PROXY protocol
// expected from the networks in from, and reports each request.
func startPlain(t *testing.T, from ...string) (string, <-chan proxied) {
	t.Helper()

	ln, err := capture.Listen(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	prefixes := make([]netip.Prefix, 0, len(from))
	for _, f := range from {
		prefixes = append(prefixes, netip.MustParsePrefix(f))
	}

	seen := make(chan proxied, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- proxied{remote: r.RemoteAddr, proxied: capture.FromContext(r.Context()).Proxied}

		_, _ = io.WriteString(w, "ok")
	})

	acc := capture.NewAcceptor(nil, false, handler, slog.New(slog.DiscardHandler)).WithProxyFrom(prefixes)

	go func() { _ = acc.Serve(t.Context(), ln) }()

	return ln.Addr().String(), seen
}

// request sends prefix and then a GET on a new connection to addr, and
// returns the status line ("" when the server closed the connection).
func request(t *testing.T, addr string, prefix []byte) string {
	t.Helper()

	d := net.Dialer{Timeout: 5 * time.Second} //nolint:exhaustruct_v5 // only the timeout matters.

	c, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write(append(prefix, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"...)); err != nil {
		return ""
	}

	line, _ := bufio.NewReader(c).ReadString('\n')

	return strings.TrimSpace(line)
}

func TestProxyV1HeaderSetsTheClientAddress(t *testing.T) {
	t.Parallel()

	addr, seen := startPlain(t, "127.0.0.0/8")

	if got := request(t, addr, []byte("PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\n")); !strings.Contains(got, "200") {
		t.Fatalf("status %q", got)
	}

	if s := <-seen; s.remote != "203.0.113.7:51234" || !s.proxied {
		t.Errorf("got %+v", s)
	}
}

func TestProxyV2HeaderSetsTheClientAddress(t *testing.T) {
	t.Parallel()

	addr, seen := startPlain(t, "127.0.0.1/32")

	h := proxyproto.HeaderProxyFromAddrs(2,
		&net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 40000}, //nolint:exhaustruct_v5 // no zone.
		&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443})   //nolint:exhaustruct_v5 // no zone.

	raw, err := h.Format()
	if err != nil {
		t.Fatal(err)
	}

	if got := request(t, addr, raw); !strings.Contains(got, "200") {
		t.Fatalf("status %q", got)
	}

	if s := <-seen; s.remote != "[2001:db8::7]:40000" || !s.proxied {
		t.Errorf("got %+v", s)
	}
}

func TestProxyHeaderIsRequiredFromAProxy(t *testing.T) {
	t.Parallel()

	addr, seen := startPlain(t, "127.0.0.0/8")

	if got := request(t, addr, nil); got != "" {
		t.Errorf("a request without the header was served: %q", got)
	}

	if got := request(t, addr, []byte("PROXY BANANA\r\n")); got != "" {
		t.Errorf("a malformed header was served: %q", got)
	}

	select {
	case s := <-seen:
		t.Errorf("handler ran: %+v", s)
	default:
	}
}

func TestOtherSourcesNeedNoHeader(t *testing.T) {
	t.Parallel()

	addr, seen := startPlain(t, "10.9.9.0/24")

	if got := request(t, addr, nil); !strings.Contains(got, "200") {
		t.Fatalf("status %q", got)
	}

	if s := <-seen; !strings.HasPrefix(s.remote, "127.0.0.1:") || s.proxied {
		t.Errorf("got %+v", s)
	}
}
