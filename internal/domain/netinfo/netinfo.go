// Package netinfo holds heuristics about networks and requests: which
// autonomous systems are hosting providers and which request headers are left
// by proxies.
package netinfo

import (
	"net/http"
	"slices"
	"strings"
)

//nolint:gochecknoglobals // read-only keyword table.
var hostingKeywords = []string{
	"akamai", "alibaba", "amazon", "aws", "azure", "choopa", "cloudflare",
	"contabo", "datacamp", "datacenter", "data center", "digitalocean",
	"fastly", "gcore", "g-core", "google cloud", "hetzner", "host", "ionos",
	"leaseweb", "linode", "m247", "microsoft", "oracle", "ovh", "scaleway",
	"server", "tencent", "vultr", "worldstream", "colocrossing", "psychz",
	"quadranet", "packet", "equinix", "zenlayer", "cogent", "upcloud",
	"kamatera", "netcup", "aeza", "stark industries", "pq hosting", "hostinger",
	"vps", "cloud", "frantech", "buyvm", "racknerd", "dmit", "bandwagon",
}

// IsHosting reports whether an AS organization name looks like a hosting or
// cloud provider rather than an access network. Exit servers of VPNs and
// proxies almost always live in such networks.
func IsHosting(org string) bool {
	o := strings.ToLower(org)
	if o == "" {
		return false
	}

	return slices.ContainsFunc(hostingKeywords, func(k string) bool { return strings.Contains(o, k) })
}

//nolint:gochecknoglobals // read-only header table.
var proxyHeaders = []string{
	"Via", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
	"X-Real-Ip", "X-Client-Ip", "Client-Ip", "X-Proxy-Id", "Proxy-Connection",
	"X-Proxy-Connection", "X-Bluecoat-Via", "X-Originating-Ip", "True-Client-Ip",
	"Cf-Connecting-Ip", "Fastly-Client-Ip", "X-Cluster-Client-Ip", "Proxy-Authorization",
	"X-Imforwards", "X-Iwproxy-Nesting", "X-Authenticated-User", "Max-Forwards",
}

// ProxyHeader is one request header that a proxy on the path added.
type ProxyHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ProxyHeaders returns the headers in h that proxies add. Browsers never send
// them on their own.
func ProxyHeaders(h http.Header) []ProxyHeader {
	var out []ProxyHeader

	for _, name := range proxyHeaders {
		if v := h.Values(name); len(v) > 0 {
			out = append(out, ProxyHeader{Name: name, Value: strings.Join(v, ", ")})
		}
	}

	return out
}
