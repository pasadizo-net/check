package httpapi

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pasadizo-net/check/internal/domain/fingerprint"
	"github.com/pasadizo-net/check/internal/domain/netinfo"
	"github.com/pasadizo-net/check/internal/domain/tcpsyn"
	"github.com/pasadizo-net/check/internal/infra/capture"
	"github.com/pasadizo-net/check/internal/infra/dnsleak"
	"github.com/pasadizo-net/check/internal/infra/geo"
)

const (
	errorKey     = "error"
	altSvcMaxAge = 86400
	msPerSecond  = 1000.0
	// maxDNSWait caps /api/dns/{token}?wait=, the long-poll for the first query.
	maxDNSWait = 5 * time.Second
)

func (s *Server) handler(aux bool) http.Handler {
	mux := http.NewServeMux()
	if s.cfg.HTTP.ServePage && !aux {
		s.pageRoutes(mux)
	} else {
		mux.HandleFunc("GET /{$}", s.root)
	}
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/info", s.info)
	mux.HandleFunc("GET /api/ip", s.ip)
	mux.HandleFunc("GET /api/ping", s.ping)
	mux.HandleFunc("GET /api/dns/{token}", s.dnsQueries)
	mux.HandleFunc("GET /api/geo/{ip}", s.geoLookup)
	mux.HandleFunc("GET /api/", notFound)

	return s.middleware(mux, aux)
}

// middleware adds CORS, Resource Timing, no-cache and, on the HTTP/3 test
// origin, the Alt-Svc header that invites the browser to switch to QUIC.
func (s *Server) middleware(next http.Handler, aux bool) http.Handler {
	_, port, _ := net.SplitHostPort(s.cfg.HTTP3.Listen)
	altSvc := fmt.Sprintf(`h3=":%s"; ma=%d`, port, altSvcMaxAge)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()

		if origin := r.Header.Get("Origin"); origin != "" {
			if allow, ok := s.originAllowed(origin, r.Host); ok {
				h.Set("Access-Control-Allow-Origin", allow)
				h.Set("Timing-Allow-Origin", allow)
				h.Add("Vary", "Origin")
			}
		}

		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")

		if aux && s.h3Enabled() {
			h.Set("Alt-Svc", altSvc)
		}

		if r.Method == http.MethodOptions {
			h.Set("Access-Control-Allow-Methods", "GET")
			w.WriteHeader(http.StatusNoContent)

			return
		}

		next.ServeHTTP(w, r)
	})
}

// writeJSON writes v compactly, which saves packets on lossy links; ?pretty
// indents it for people reading it with curl.
func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	enc := json.NewEncoder(w)
	if r.URL.Query().Has("pretty") {
		enc.SetIndent("", "  ")
	}

	_ = enc.Encode(v) //nolint:errchkjson // the status line is out; a write error has no one to go to.
}

// writeError writes {"error": msg}, which the page shows as it is.
func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	writeJSON(w, r, status, map[string]string{errorKey: msg})
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusNotFound, "this backend has no such endpoint")
}

func (s *Server) root(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintf(w, "pasadizo-check backend %s\n%s\n%s\n", s.version,
		"Open the page at https://pasadizo-net.github.io/check/",
		"API: /api/health /api/info /api/ip /api/ping /api/dns/{token} /api/geo/{ip} (add ?pretty to indent)")
}

type features struct {
	TLSFingerprint bool `json:"tls_fingerprint"`
	HTTP2          bool `json:"http2"`
	HTTP3          bool `json:"http3"`
	TCPSYN         bool `json:"tcp_syn"`
	TCPInfo        bool `json:"tcp_info"`
	DNSLeak        bool `json:"dns_leak"`
	Geo            bool `json:"geo"`
}

type endpoints struct {
	IPv4  string `json:"ipv4,omitempty"`
	IPv6  string `json:"ipv6,omitempty"`
	HTTP3 string `json:"http3,omitempty"`
}

type healthResponse struct {
	Status    string    `json:"status"`
	Service   string    `json:"service"`
	Version   string    `json:"version"`
	Features  features  `json:"features"`
	Endpoints endpoints `json:"endpoints"`
	DNSZone   string    `json:"dns_zone,omitempty"`
	Time      time.Time `json:"time"`
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	// Behind a TCP proxy the SYN and TCP statistics are the proxy's.
	linux := runtime.GOOS == "linux" && len(s.cfg.HTTP.ProxyProtocolFrom) == 0
	tlsOn := s.certs != nil

	resp := healthResponse{
		Status:  "ok",
		Service: "pasadizo-check",
		Version: s.version,
		Features: features{
			TLSFingerprint: tlsOn,
			HTTP2:          tlsOn,
			HTTP3:          s.h3Enabled(),
			TCPSYN:         linux,
			TCPInfo:        linux,
			DNSLeak:        s.dns != nil,
			Geo:            s.geo != nil,
		},
		Endpoints: s.endpoints(r),
		DNSZone:   "",
		Time:      time.Now().UTC(),
	}

	if s.dns != nil {
		resp.DNSZone = s.dns.Zone()
	}

	writeJSON(w, r, http.StatusOK, resp)
}

func (s *Server) endpoints(r *http.Request) endpoints {
	scheme := "http"
	if s.certs != nil {
		scheme = "https"
	}

	e := endpoints{IPv4: s.cfg.Endpoints.IPv4, IPv6: s.cfg.Endpoints.IPv6, HTTP3: s.cfg.Endpoints.HTTP3}

	if s.dns != nil {
		zone := s.dns.Zone()
		if e.IPv4 == "" && s.dns.HasIPv4() {
			e.IPv4 = scheme + "://" + dnsleak.LabelIPv4 + "." + zone
		}

		if e.IPv6 == "" && s.dns.HasIPv6() {
			e.IPv6 = scheme + "://" + dnsleak.LabelIPv6 + "." + zone
		}
	}

	if e.HTTP3 == "" && s.h3Enabled() {
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}

		_, port, _ := net.SplitHostPort(s.cfg.HTTP3.Listen)
		e.HTTP3 = "https://" + net.JoinHostPort(host, port)
	}

	return e
}

func clientAddr(r *http.Request) netip.AddrPort {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.AddrPort{}
	}

	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func ipVersion(a netip.Addr) int {
	if a.Is4() {
		return 4
	}

	return 6
}

type ipResponse struct {
	IP        string    `json:"ip"`
	IPVersion int       `json:"ip_version"`
	Protocol  string    `json:"protocol"`
	Geo       *geo.Info `json:"geo"`
}

func (s *Server) ip(w http.ResponseWriter, r *http.Request) {
	a := clientAddr(r).Addr()
	writeJSON(w, r, http.StatusOK, ipResponse{
		IP:        a.String(),
		IPVersion: ipVersion(a),
		Protocol:  r.Proto,
		Geo:       s.geo.Lookup(a),
	})
}

// geoLookup answers what the local databases know about an address. The page
// uses it for addresses that WebRTC or DNS exposed, so that it does not need
// to send them to a third-party service.
func (s *Server) geoLookup(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "not an IP address")

		return
	}

	writeJSON(w, r, http.StatusOK, map[string]*geo.Info{"geo": s.geo.Lookup(a)})
}

type pingResponse struct {
	ConnID   uint64 `json:"conn_id"`
	Protocol string `json:"protocol"`
}

func (s *Server) ping(w http.ResponseWriter, r *http.Request) {
	var id uint64
	if c := capture.FromContext(r.Context()); c != nil {
		id = c.ID
	}

	writeJSON(w, r, http.StatusOK, pingResponse{ConnID: id, Protocol: r.Proto})
}

type tlsSummary struct {
	Version  string `json:"version"`
	Cipher   string `json:"cipher"`
	ALPN     string `json:"alpn"`
	SNI      string `json:"sni"`
	Resumed  bool   `json:"resumed"`
	ECH      bool   `json:"ech"`
	KeyGroup string `json:"key_group,omitempty"`
}

type tcpReport struct {
	SYN        *tcpsyn.SYN       `json:"syn"`
	SYNError   string            `json:"syn_error,omitempty"`
	Stats      *capture.TCPStats `json:"stats"`
	StatsError string            `json:"stats_error,omitempty"`
}

type quicReport struct {
	SmoothedRTTMillis float64 `json:"smoothed_rtt_ms"`
	MinRTTMillis      float64 `json:"min_rtt_ms"`
	LatestRTTMillis   float64 `json:"latest_rtt_ms"`
}

type header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type infoResponse struct {
	ConnID       uint64                `json:"conn_id"`
	ConnAgeMs    int64                 `json:"conn_age_ms"`
	IP           string                `json:"ip"`
	Port         uint16                `json:"port"`
	IPVersion    int                   `json:"ip_version"`
	Geo          *geo.Info             `json:"geo"`
	Protocol     string                `json:"protocol"`
	TLS          *tlsSummary           `json:"tls"`
	Fingerprint  *fingerprint.TLS      `json:"tls_fingerprint"`
	HTTP2        *capture.HTTP2        `json:"http2"`
	HeaderOrder  []string              `json:"header_order"`
	Headers      []header              `json:"headers"`
	ProxyHeaders []netinfo.ProxyHeader `json:"proxy_headers"`
	TCP          *tcpReport            `json:"tcp"`
	QUIC         *quicReport           `json:"quic"`
	ServerTime   time.Time             `json:"server_time"`
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	ap := clientAddr(r)

	resp := infoResponse{
		ConnID:       0,
		ConnAgeMs:    0,
		IP:           ap.Addr().String(),
		Port:         ap.Port(),
		IPVersion:    ipVersion(ap.Addr()),
		Geo:          s.geo.Lookup(ap.Addr()),
		Protocol:     r.Proto,
		TLS:          nil,
		Fingerprint:  nil,
		HTTP2:        nil,
		HeaderOrder:  nil,
		Headers:      requestHeaders(r),
		ProxyHeaders: netinfo.ProxyHeaders(r.Header),
		TCP:          nil,
		QUIC:         nil,
		ServerTime:   time.Now().UTC(),
	}

	if c := capture.FromContext(r.Context()); c != nil {
		fillFromConn(&resp, c, r)
	}

	writeJSON(w, r, http.StatusOK, resp)
}

func fillFromConn(resp *infoResponse, c *capture.Conn, r *http.Request) {
	resp.ConnID = c.ID
	resp.ConnAgeMs = time.Since(c.Accepted).Milliseconds()

	if st := c.TLS(); st != nil {
		resp.TLS = &tlsSummary{
			Version:  fingerprint.VersionName(st.Version),
			Cipher:   tls.CipherSuiteName(st.CipherSuite),
			ALPN:     st.NegotiatedProtocol,
			SNI:      st.ServerName,
			Resumed:  st.DidResume,
			ECH:      st.ECHAccepted,
			KeyGroup: st.CurveID.String(),
		}
	}

	if h := c.Hello(); h != nil {
		fp := fingerprint.Compute(*h)
		resp.Fingerprint = &fp
	}

	plain := c.Plain()

	switch r.ProtoMajor {
	case 2:
		if h2, ok := capture.ParseHTTP2(plain); ok {
			resp.HTTP2 = h2
			resp.HeaderOrder = h2.HeaderOrder
		}
	case 1:
		resp.HeaderOrder = capture.HTTP1HeaderOrder(plain)
	}

	if q := c.QUICStats(); q != nil {
		resp.QUIC = &quicReport{
			SmoothedRTTMillis: q.SmoothedRTT.Seconds() * msPerSecond,
			MinRTTMillis:      q.MinRTT.Seconds() * msPerSecond,
			LatestRTTMillis:   q.LatestRTT.Seconds() * msPerSecond,
		}

		return
	}

	if c.Proxied {
		return // the SYN and TCP statistics would be the proxy's.
	}

	resp.TCP = tcpFromConn(c)
}

func tcpFromConn(c *capture.Conn) *tcpReport {
	rep := &tcpReport{SYN: nil, SYNError: "", Stats: nil, StatsError: ""}

	if raw := c.SYN(); raw != nil {
		syn, err := tcpsyn.Parse(raw)
		if err != nil {
			rep.SYNError = err.Error()
		} else {
			rep.SYN = &syn
		}
	} else {
		rep.SYNError = "the kernel did not keep the SYN (only Linux does)"
	}

	stats, err := c.TCPStats()
	if err != nil {
		rep.StatsError = err.Error()
	} else {
		rep.Stats = stats
	}

	return rep
}

func requestHeaders(r *http.Request) []header {
	out := make([]header, 0, len(r.Header)+1)
	if r.Host != "" {
		out = append(out, header{Name: "Host", Value: r.Host})
	}

	for name, vals := range r.Header {
		if strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "Authorization") {
			continue
		}

		out = append(out, header{Name: name, Value: strings.Join(vals, ", ")})
	}

	slices.SortFunc(out, func(a, b header) int { return strings.Compare(a.Name, b.Name) })

	return out
}

type dnsQueryReport struct {
	dnsleak.Query

	ResolverGeo *geo.Info `json:"resolver_geo"`
	ECSGeo      *geo.Info `json:"ecs_geo,omitempty"`
}

type dnsResponse struct {
	Token   string           `json:"token"`
	Zone    string           `json:"zone"`
	Queries []dnsQueryReport `json:"queries"`
}

func (s *Server) dnsQueries(w http.ResponseWriter, r *http.Request) {
	if s.dns == nil {
		writeError(w, r, http.StatusNotFound, "the DNS leak test is not enabled on this backend")

		return
	}

	token := r.PathValue("token")
	if !dnsleak.ValidToken(token) {
		writeError(w, r, http.StatusBadRequest, "token must be 16 hex characters")

		return
	}

	wait, ok := dnsWait(r.URL.Query().Get("wait"))
	if !ok {
		writeError(w, r, http.StatusBadRequest, "wait must be a number of seconds")

		return
	}

	var queries []dnsleak.Query
	if wait > 0 {
		queries = s.dns.Wait(r.Context(), token, wait)
	} else {
		queries = s.dns.Queries(token)
	}

	out := dnsResponse{Token: token, Zone: s.dns.Zone(), Queries: make([]dnsQueryReport, 0, len(queries))}

	for _, q := range queries {
		rep := dnsQueryReport{Query: q, ResolverGeo: s.geo.Lookup(q.Resolver), ECSGeo: nil}
		if q.ECS != "" {
			if p, err := netip.ParsePrefix(q.ECS); err == nil {
				rep.ECSGeo = s.geo.Lookup(p.Addr())
			}
		}

		out.Queries = append(out.Queries, rep)
	}

	writeJSON(w, r, http.StatusOK, out)
}

// dnsWait parses ?wait=, in seconds, capped at maxDNSWait. An empty value is
// no wait.
func dnsWait(v string) (time.Duration, bool) {
	if v == "" {
		return 0, true
	}

	secs, err := strconv.ParseFloat(v, 64)
	if err != nil || !(secs >= 0) { // also refuses NaN
		return 0, false
	}

	return time.Duration(min(secs, maxDNSWait.Seconds()) * float64(time.Second)), true
}
