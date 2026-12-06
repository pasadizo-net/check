package dnsleak //nolint:testpackage // tests the unexported query handler.

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeWriter is a dns.ResponseWriter that keeps the reply.
type fakeWriter struct {
	dns.ResponseWriter

	remote net.Addr
	reply  *dns.Msg
}

func (f *fakeWriter) RemoteAddr() net.Addr { return f.remote }

func (f *fakeWriter) WriteMsg(m *dns.Msg) error {
	f.reply = m

	return nil
}

func newServer() *Server {
	return New(Config{
		Listen: "",
		Zone:   "Leak.Example.org",
		IPv4:   netip.MustParseAddr("192.0.2.1"),
		IPv6:   netip.MustParseAddr("2001:db8::1"),
		NS:     []string{"ns.example.org"},
	}, slog.New(slog.DiscardHandler))
}

func ask(s *Server, name string, qtype uint16, ecs string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)

	if ecs != "" {
		p := netip.MustParsePrefix(ecs)
		m.SetEdns0(dns.DefaultMsgSize, false)
		opt := m.IsEdns0()
		opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{ //nolint:exhaustruct_v5 // scope is set by the resolver.
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: uint8(p.Bits()), //nolint:gosec // a prefix length is at most 128.
			Address:       net.IP(p.Addr().AsSlice()),
		})
	}

	w := &fakeWriter{remote: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5353}} //nolint:exhaustruct_v5 // test fake.
	s.serve(w, m)

	return w.reply
}

func TestTokenQueriesAreRecorded(t *testing.T) {
	t.Parallel()

	s := newServer()

	r := ask(s, "0123456789abcdef-1.leak.example.org.", dns.TypeA, "198.51.100.0/24")
	if len(r.Answer) != 1 || r.Answer[0].Header().Ttl != 0 {
		t.Fatalf("test names must answer with TTL 0: %v", r.Answer)
	}

	q := s.Queries("0123456789abcdef")
	if len(q) != 1 {
		t.Fatalf("queries = %v", q)
	}

	if q[0].Resolver.String() != "203.0.113.9" || q[0].ECS != "198.51.100.0/24" || q[0].Type != "A" {
		t.Fatalf("recorded %+v", q[0])
	}
}

func TestFamilyNames(t *testing.T) {
	t.Parallel()

	s := newServer()

	if r := ask(s, "v4.leak.example.org.", dns.TypeAAAA, ""); len(r.Answer) != 0 {
		t.Fatalf("v4 must not answer AAAA: %v", r.Answer)
	}

	if r := ask(s, "v6.leak.example.org.", dns.TypeA, ""); len(r.Answer) != 0 {
		t.Fatalf("v6 must not answer A: %v", r.Answer)
	}

	if r := ask(s, "v6.leak.example.org.", dns.TypeAAAA, ""); len(r.Answer) != 1 {
		t.Fatalf("v6 must answer AAAA: %v", r.Answer)
	}

	if len(s.Queries("v4")) != 0 {
		t.Fatal("reserved labels must not be recorded as tokens")
	}
}

func TestOutsideZoneIsRefused(t *testing.T) {
	t.Parallel()

	if r := ask(newServer(), "example.com.", dns.TypeA, ""); r.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %s", dns.RcodeToString[r.Rcode])
	}
}

func TestApexAnswersNSAndSOA(t *testing.T) {
	t.Parallel()

	s := newServer()

	if r := ask(s, "leak.example.org.", dns.TypeNS, ""); len(r.Answer) != 1 {
		t.Fatalf("NS = %v", r.Answer)
	}

	if r := ask(s, "leak.example.org.", dns.TypeSOA, ""); len(r.Answer) != 1 || !r.Authoritative {
		t.Fatalf("SOA = %v", r.Answer)
	}
}

func TestValidToken(t *testing.T) {
	t.Parallel()

	for tok, want := range map[string]bool{
		"0123456789abcdef":   true,
		"0123456789ABCDEF":   false,
		"0123456789abcdef-1": false, // the API takes the bare token
		"short":              false,
	} {
		if got := ValidToken(tok); got != want {
			t.Errorf("ValidToken(%q) = %v", tok, got)
		}
	}
}

const waitToken = "0123456789abcdef"

func TestWaitReturnsRecordedQueriesAtOnce(t *testing.T) {
	t.Parallel()

	s := newServer()
	ask(s, waitToken+"-1.leak.example.org.", dns.TypeA, "")

	start := time.Now()
	if q := s.Wait(t.Context(), waitToken, 5*time.Second); len(q) != 1 {
		t.Fatalf("queries = %v", q)
	}

	if took := time.Since(start); took > time.Second {
		t.Fatalf("Wait took %s with a query already recorded", took)
	}
}

func TestWaitReturnsWhenTheFirstQueryArrives(t *testing.T) {
	t.Parallel()

	s := newServer()

	go func() {
		time.Sleep(50 * time.Millisecond)
		ask(s, waitToken+"-1.leak.example.org.", dns.TypeA, "")
		ask(s, waitToken+"-2.leak.example.org.", dns.TypeAAAA, "")
	}()

	start := time.Now()
	q := s.Wait(t.Context(), waitToken, 5*time.Second)

	if len(q) != 2 {
		t.Fatalf("queries = %v, want both resolvers' queries", q)
	}

	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("Wait took %s; it must answer soon after the first query", took)
	}
}

func TestWaitGivesUpAfterTheLimit(t *testing.T) {
	t.Parallel()

	s := newServer()
	start := time.Now()

	if q := s.Wait(t.Context(), waitToken, 100*time.Millisecond); len(q) != 0 {
		t.Fatalf("queries = %v", q)
	}

	if took := time.Since(start); took < 100*time.Millisecond || took > 2*time.Second {
		t.Fatalf("Wait took %s, want about 100ms", took)
	}
}

func TestWaitStopsWithTheRequest(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if q := newServer().Wait(ctx, waitToken, 5*time.Second); len(q) != 0 {
		t.Fatalf("queries = %v", q)
	}
}
