package capture_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/pasadizo-net/check/internal/domain/tcpsyn"
	"github.com/pasadizo-net/check/internal/infra/capture"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{ //nolint:exhaustruct_v5 // test certificate.
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"}, //nolint:exhaustruct_v5 // test certificate.
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key} //nolint:exhaustruct_v5 // test certificate.
}

type observed struct {
	conn  *capture.Conn
	proto string
}

// startAcceptor serves TLS on a local port and reports each request's
// connection on the returned channel.
func startAcceptor(t *testing.T) (string, <-chan observed) {
	t.Helper()

	ln, err := capture.Listen(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	seen := make(chan observed, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- observed{conn: capture.FromContext(r.Context()), proto: r.Proto}

		_, _ = io.WriteString(w, "ok")
	})

	conf := &tls.Config{ //nolint:exhaustruct_v5 // test config.
		Certificates: []tls.Certificate{selfSigned(t)},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}

	go func() {
		_ = capture.NewAcceptor(conf, false, handler, slog.New(slog.DiscardHandler)).Serve(t.Context(), ln)
	}()

	return "https://" + ln.Addr().String() + "/", seen
}

func getHTTP2(t *testing.T, url string) {
	t.Helper()

	client := &http.Client{Transport: &http.Transport{ //nolint:exhaustruct_v5 // test client.
		//nolint:gosec,exhaustruct_v5 // self-signed test certificate.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
		Proxy:             nil,
	}}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	_ = resp.Body.Close()
}

func TestAcceptorHTTP2(t *testing.T) {
	t.Parallel()

	url, seen := startAcceptor(t)
	getHTTP2(t, url)

	o := <-seen
	if o.proto != "HTTP/2.0" {
		t.Fatalf("proto = %s, want HTTP/2.0", o.proto)
	}

	if o.conn == nil || o.conn.Hello() == nil {
		t.Fatal("ClientHello was not captured")
	}

	h2, ok := capture.ParseHTTP2(o.conn.Plain())
	if !ok || h2.PseudoOrder == "" || len(h2.Settings) == 0 {
		t.Fatalf("HTTP/2 fingerprint not parsed: %+v", h2)
	}

	if runtime.GOOS == "linux" {
		checkLinuxCapture(t, o.conn)
	}
}

// checkLinuxCapture checks the parts only Linux provides: the saved SYN and TCP_INFO.
func checkLinuxCapture(t *testing.T, c *capture.Conn) {
	t.Helper()

	syn, err := tcpsyn.Parse(c.SYN())
	if err != nil {
		t.Fatalf("SYN: %v", err)
	}

	if syn.MSS == 0 || syn.TTL == 0 {
		t.Fatalf("SYN looks empty: %+v", syn)
	}

	if _, err := c.TCPStats(); err != nil {
		t.Fatalf("TCP_INFO: %v", err)
	}
}

func TestHTTP1HeaderOrder(t *testing.T) {
	t.Parallel()

	raw := "GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: y\r\nAccept: */*\r\n\r\n"

	got := capture.HTTP1HeaderOrder([]byte(raw))
	want := []string{"Host", "User-Agent", "Accept"}

	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}
