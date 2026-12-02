package httpapi

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strings"

	"github.com/pasadizo-net/check/web"
)

// pageRoutes serves the page from the binary (http.serve_page), so one origin
// carries the page and the API: https://check.example.org/ opens the page,
// already pointed at this backend.
func (s *Server) pageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /config.js", s.pageConfig)
	mux.Handle("GET /", http.FileServerFS(pageFiles()))
}

func pageFiles() fs.FS {
	return web.Files
}

// pageConfig is the page's config.js, pointing at the origin the page was
// loaded from.
func (s *Server) pageConfig(w http.ResponseWriter, r *http.Request) {
	// The main listener does the TLS handshake itself (to keep the
	// ClientHello), so r.TLS is never set: the certificate decides.
	scheme := "http"
	if s.certs != nil {
		scheme = "https"
	}

	// The Host header comes from the client: only a host name or an address
	// with an optional port may go into the script.
	if !plainHost(r.Host) {
		http.Error(w, "bad host", http.StatusBadRequest)

		return
	}

	backend, err := json.Marshal(scheme + "://" + r.Host)
	if err != nil {
		http.Error(w, "bad host", http.StatusBadRequest)

		return
	}

	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = fmt.Fprintf(w, "export default {\n  backend: %s,\n};\n", backend)
}

// plainHost reports whether host has only the characters of a host name, an
// IPv4 or bracketed IPv6 address and a port.
func plainHost(host string) bool {
	if host == "" || len(host) > 260 {
		return false
	}

	for _, c := range host {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}

	return true
}

// sameHost reports whether origin names the host the request came to (any
// port), so the page this backend serves may call its own HTTP/3 origin.
func sameHost(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return false
	}

	h := host
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}

	return strings.EqualFold(u.Hostname(), strings.Trim(h, "[]"))
}
