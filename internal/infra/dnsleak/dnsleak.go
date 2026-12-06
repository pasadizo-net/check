// Package dnsleak is a small authoritative DNS server for the DNS leak test.
// The browser resolves random names under the zone; the server records which
// resolvers asked (and the client subnet they forwarded, if any), and the
// page reads that list back over HTTP.
package dnsleak

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	tokenTTL       = 10 * time.Minute
	maxTokens      = 100_000
	maxPerToken    = 64
	janitorPeriod  = time.Minute
	recordTTL      = 300
	soaRefresh     = 3600
	soaRetry       = 600
	soaExpire      = 86400
	soaMinimum     = 0
	hostmasterUser = "hostmaster"
	// waitSettle is how long Wait keeps collecting after the first query, so
	// that the other resolvers asking for the same names are in the answer.
	waitSettle = 800 * time.Millisecond
)

// Reserved labels directly under the zone.
const (
	LabelIPv4 = "v4"
	LabelIPv6 = "v6"
)

//nolint:gochecknoglobals // compiled once.
var tokenRE = regexp.MustCompile(`^([0-9a-f]{16})(?:-[0-9]{1,3})?$`)

// Query is one DNS query the server received for a test token.
type Query struct {
	Resolver netip.Addr `json:"resolver"`
	// ECS is the EDNS Client Subnet the resolver forwarded: part of the
	// client's real address.
	ECS   string    `json:"ecs,omitempty"`
	Type  string    `json:"type"`
	Proto string    `json:"proto"`
	Name  string    `json:"name"`
	Time  time.Time `json:"time"`
}

type entry struct {
	created time.Time
	queries []Query
	// notify is closed, and replaced, when a query is recorded.
	notify chan struct{}
}

func newEntry(created time.Time) *entry {
	return &entry{created: created, queries: nil, notify: make(chan struct{})}
}

// Config configures the DNS server.
type Config struct {
	Listen string
	Zone   string
	IPv4   netip.Addr
	IPv6   netip.Addr
	NS     []string
}

// Server answers for the zone and records the test queries.
type Server struct {
	cfg    Config
	zone   string
	logger *slog.Logger

	mu     sync.Mutex
	tokens map[string]*entry
}

// New returns a server for cfg.
func New(cfg Config, logger *slog.Logger) *Server {
	return &Server{
		cfg:    cfg,
		zone:   dns.Fqdn(strings.ToLower(cfg.Zone)),
		logger: logger,
		mu:     sync.Mutex{},
		tokens: make(map[string]*entry),
	}
}

// HasIPv4 reports whether names under the zone answer A records.
func (s *Server) HasIPv4() bool { return s.cfg.IPv4.IsValid() }

// HasIPv6 reports whether names under the zone answer AAAA records.
func (s *Server) HasIPv6() bool { return s.cfg.IPv6.IsValid() }

// Zone returns the zone without the trailing dot.
func (s *Server) Zone() string { return strings.TrimSuffix(s.zone, ".") }

// Run serves DNS over UDP and TCP until ctx is done.
func (s *Server) Run(ctx context.Context) error {
	mux := dns.NewServeMux()
	mux.HandleFunc(s.zone, s.serve)

	servers := []*dns.Server{
		{Addr: s.cfg.Listen, Net: "udp", Handler: mux}, //nolint:exhaustruct_v5 // library defaults.
		{Addr: s.cfg.Listen, Net: "tcp", Handler: mux}, //nolint:exhaustruct_v5 // library defaults.
	}

	errc := make(chan error, len(servers))

	for _, srv := range servers {
		go func() { errc <- srv.ListenAndServe() }()
	}

	go s.janitor(ctx)

	select {
	case <-ctx.Done():
		for _, srv := range servers {
			_ = srv.Shutdown()
		}

		return nil
	case err := <-errc:
		for _, srv := range servers {
			_ = srv.Shutdown()
		}

		return fmt.Errorf("dns server: %w", err)
	}
}

// Queries returns the queries recorded for token.
func (s *Server) Queries(token string) []Query {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.tokens[token]
	if !ok {
		return []Query{}
	}

	return append([]Query(nil), e.queries...)
}

// Wait returns the queries recorded for token. When there are none yet, it
// waits up to d for the first one, then a little longer for the other
// resolvers, so that the page can ask once instead of polling.
func (s *Server) Wait(ctx context.Context, token string, d time.Duration) []Query {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()

	s.mu.Lock()

	e, ok := s.tokens[token]
	if !ok {
		if len(s.tokens) >= maxTokens {
			s.mu.Unlock()

			return []Query{}
		}

		e = newEntry(time.Now().UTC())
		s.tokens[token] = e
	}

	if len(e.queries) > 0 {
		out := append([]Query(nil), e.queries...)
		s.mu.Unlock()

		return out
	}

	notify := e.notify
	s.mu.Unlock()

	select {
	case <-notify:
		settle := time.NewTimer(waitSettle)
		defer settle.Stop()

		select {
		case <-settle.C:
		case <-ctx.Done():
		}
	case <-ctx.Done():
	}

	return s.Queries(token)
}

// ValidToken reports whether token has the format the page generates.
func ValidToken(token string) bool {
	m := tokenRE.FindStringSubmatch(token)

	return m != nil && m[1] == token
}

func (s *Server) janitor(ctx context.Context) {
	t := time.NewTicker(janitorPeriod)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.mu.Lock()
			for k, e := range s.tokens {
				if now.Sub(e.created) > tokenTTL {
					delete(s.tokens, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) record(label string, q Query) {
	m := tokenRE.FindStringSubmatch(label)
	if m == nil {
		return
	}

	token := m[1]

	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.tokens[token]
	if !ok {
		if len(s.tokens) >= maxTokens {
			return
		}

		e = newEntry(q.Time)
		s.tokens[token] = e
	}

	if len(e.queries) < maxPerToken {
		e.queries = append(e.queries, q)
		close(e.notify)
		e.notify = make(chan struct{})
	}
}

func (s *Server) serve(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true

	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(resp)

		return
	}

	q := req.Question[0]
	name := strings.ToLower(q.Name)

	label, ok := s.firstLabel(name)
	if !ok {
		resp.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(resp)

		return
	}

	if label != "" {
		s.record(label, Query{
			Resolver: remoteAddr(w.RemoteAddr()),
			ECS:      clientSubnet(req),
			Type:     dns.TypeToString[q.Qtype],
			Proto:    w.RemoteAddr().Network(),
			Name:     strings.TrimSuffix(name, "."),
			Time:     time.Now().UTC(),
		})
	}

	resp.Answer = s.answer(name, label, q.Qtype)
	if len(resp.Answer) == 0 {
		resp.Ns = []dns.RR{s.soa()}
	}

	if err := w.WriteMsg(resp); err != nil {
		s.logger.Debug("dns write", "error", err)
	}
}

// firstLabel returns the label directly under the zone ("" for the apex).
// It returns false for names outside the zone.
func (s *Server) firstLabel(name string) (string, bool) {
	if name == s.zone {
		return "", true
	}

	rest, ok := strings.CutSuffix(name, "."+s.zone)
	if !ok {
		return "", false
	}

	labels := strings.Split(rest, ".")

	return labels[len(labels)-1], true
}

func (s *Server) answer(name, label string, qtype uint16) []dns.RR {
	ttl := uint32(recordTTL)
	if label != "" && label != LabelIPv4 && label != LabelIPv6 {
		ttl = 0 // test names must never be cached
	}

	hdr := func(t uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: ttl, Rdlength: 0}
	}

	var out []dns.RR

	switch qtype {
	case dns.TypeA:
		if s.cfg.IPv4.IsValid() && label != LabelIPv6 {
			out = append(out, &dns.A{Hdr: hdr(dns.TypeA), A: net.IP(s.cfg.IPv4.AsSlice())})
		}
	case dns.TypeAAAA:
		if s.cfg.IPv6.IsValid() && label != LabelIPv4 {
			out = append(out, &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.IP(s.cfg.IPv6.AsSlice())})
		}
	case dns.TypeNS:
		if label == "" {
			for _, ns := range s.cfg.NS {
				out = append(out, &dns.NS{Hdr: hdr(dns.TypeNS), Ns: dns.Fqdn(ns)})
			}
		}
	case dns.TypeSOA:
		if label == "" {
			out = append(out, s.soa())
		}
	}

	return out
}

func (s *Server) soa() *dns.SOA {
	ns := s.zone
	if len(s.cfg.NS) > 0 {
		ns = dns.Fqdn(s.cfg.NS[0])
	}

	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: s.zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: recordTTL, Rdlength: 0},
		Ns:      ns,
		Mbox:    hostmasterUser + "." + s.zone,
		Serial:  1,
		Refresh: soaRefresh,
		Retry:   soaRetry,
		Expire:  soaExpire,
		Minttl:  soaMinimum,
	}
}

func remoteAddr(a net.Addr) netip.Addr {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}

	return ap.Addr().Unmap()
}

func clientSubnet(req *dns.Msg) string {
	opt := req.IsEdns0()
	if opt == nil {
		return ""
	}

	for _, o := range opt.Option {
		if sub, ok := o.(*dns.EDNS0_SUBNET); ok && sub.SourceNetmask > 0 {
			return fmt.Sprintf("%s/%d", sub.Address, sub.SourceNetmask)
		}
	}

	return ""
}
