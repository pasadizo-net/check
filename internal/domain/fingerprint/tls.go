// Package fingerprint computes TLS client fingerprints (JA3 and JA4) from the
// fields of a ClientHello. It is pure: the caller extracts the fields.
package fingerprint

import (
	"crypto/md5" //nolint:gosec // JA3 is defined as an MD5 digest; it is an identifier, not a security control.
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Extension IDs that JA4 treats specially.
const (
	extServerName = 0x0000
	extALPN       = 0x0010
)

// Hello holds the fields of a TLS ClientHello that the fingerprints need.
// The slices keep the order in which the client sent the values, GREASE
// values included.
type Hello struct {
	QUIC       bool
	ServerName string
	Versions   []uint16
	Ciphers    []uint16
	Extensions []uint16
	Curves     []uint16
	Points     []uint8
	SigAlgs    []uint16
	ALPN       []string
}

// TLS is the fingerprint report for one ClientHello.
type TLS struct {
	JA3        string   `json:"ja3"`
	JA3Hash    string   `json:"ja3_hash"`
	JA4        string   `json:"ja4"`
	JA4Raw     string   `json:"ja4_r"`
	GREASE     bool     `json:"grease"`
	SNI        string   `json:"sni"`
	ALPN       []string `json:"alpn"`
	Versions   []string `json:"versions"`
	Ciphers    []string `json:"ciphers"`
	Extensions []string `json:"extensions"`
	Curves     []string `json:"curves"`
	SigAlgs    []string `json:"sig_algs"`
}

// IsGREASE reports whether v is a GREASE value (RFC 8701): 0x?a?a with both
// bytes equal.
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

func withoutGREASE(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !IsGREASE(v) {
			out = append(out, v)
		}
	}

	return out
}

func hasGREASE(lists ...[]uint16) bool {
	for _, l := range lists {
		if slices.ContainsFunc(l, IsGREASE) {
			return true
		}
	}

	return false
}

func hex4(vs []uint16) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = fmt.Sprintf("%04x", v)
	}

	return out
}

func decJoin(vs []uint16) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = strconv.Itoa(int(v))
	}

	return strings.Join(parts, "-")
}

// Compute returns the fingerprint report for h.
func Compute(h Hello) TLS {
	ciphers := withoutGREASE(h.Ciphers)
	exts := withoutGREASE(h.Extensions)
	curves := withoutGREASE(h.Curves)
	versions := withoutGREASE(h.Versions)

	ja3 := ja3String(versions, ciphers, exts, curves, h.Points)
	sum := md5.Sum([]byte(ja3)) //nolint:gosec // see the import comment.

	ja4, ja4r := ja4Strings(h, versions, ciphers, exts)

	return TLS{
		JA3:        ja3,
		JA3Hash:    hex.EncodeToString(sum[:]),
		JA4:        ja4,
		JA4Raw:     ja4r,
		GREASE:     hasGREASE(h.Ciphers, h.Extensions, h.Curves, h.Versions),
		SNI:        h.ServerName,
		ALPN:       h.ALPN,
		Versions:   VersionNames(versions),
		Ciphers:    hex4(h.Ciphers),
		Extensions: ExtensionNames(h.Extensions),
		Curves:     hex4(h.Curves),
		SigAlgs:    hex4(h.SigAlgs),
	}
}

// ja3String builds the JA3 text. The ClientHello's legacy version field is
// not visible through crypto/tls; every client that supports TLS 1.2 or later
// sends 0x0303 (771) there, so that value is used.
func ja3String(versions, ciphers, exts, curves []uint16, points []uint8) string {
	legacy := uint16(0x0303)
	if len(versions) > 0 && slices.Max(versions) < 0x0303 {
		legacy = slices.Max(versions)
	}

	pts := make([]uint16, len(points))
	for i, p := range points {
		pts[i] = uint16(p)
	}

	return strings.Join([]string{
		strconv.Itoa(int(legacy)),
		decJoin(ciphers),
		decJoin(exts),
		decJoin(curves),
		decJoin(pts),
	}, ",")
}

func ja4Version(versions []uint16) string {
	if len(versions) == 0 {
		return "00"
	}

	switch slices.Max(versions) {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func ja4ALPN(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}

	v := alpn[0]
	first, last := v[0], v[len(v)-1]

	if isAlnum(first) && isAlnum(last) {
		return string([]byte{first, last})
	}

	h := hex.EncodeToString([]byte(v))

	return string([]byte{h[0], h[len(h)-1]})
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}

	sum := sha256.Sum256([]byte(s))

	return hex.EncodeToString(sum[:])[:12]
}

func ja4Strings(h Hello, versions, ciphers, exts []uint16) (string, string) {
	proto := "t"
	if h.QUIC {
		proto = "q"
	}

	sni := "i"
	if h.ServerName != "" {
		sni = "d"
	}

	prefix := fmt.Sprintf("%s%s%s%02d%02d%s",
		proto, ja4Version(versions), sni,
		min(len(ciphers), 99), min(len(exts), 99), ja4ALPN(h.ALPN))

	sortedCiphers := slices.Sorted(slices.Values(ciphers))
	cipherPart := strings.Join(hex4(sortedCiphers), ",")

	var sortedExts []uint16

	for _, e := range exts {
		if e != extServerName && e != extALPN {
			sortedExts = append(sortedExts, e)
		}
	}

	slices.Sort(sortedExts)

	extPart := strings.Join(hex4(sortedExts), ",")
	if sig := withoutGREASE(h.SigAlgs); len(sig) > 0 {
		extPart += "_" + strings.Join(hex4(sig), ",")
	}

	ja4 := prefix + "_" + hash12(cipherPart) + "_" + hash12(extPart)
	raw := prefix + "_" + cipherPart + "_" + extPart

	return ja4, raw
}

// VersionNames returns readable names of TLS versions.
func VersionNames(vs []uint16) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, VersionName(v))
	}

	return out
}

// VersionName returns the readable name of one TLS version.
func VersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

//nolint:gochecknoglobals // read-only lookup table.
var extensionNames = map[uint16]string{
	0x0000: "server_name",
	0x0005: "status_request",
	0x000a: "supported_groups",
	0x000b: "ec_point_formats",
	0x000d: "signature_algorithms",
	0x0010: "alpn",
	0x0012: "signed_certificate_timestamp",
	0x0015: "padding",
	0x0017: "extended_master_secret",
	0x001b: "compress_certificate",
	0x001c: "record_size_limit",
	0x0022: "delegated_credentials",
	0x0023: "session_ticket",
	0x0029: "pre_shared_key",
	0x002a: "early_data",
	0x002b: "supported_versions",
	0x002d: "psk_key_exchange_modes",
	0x0031: "post_handshake_auth",
	0x0033: "key_share",
	0x0039: "quic_transport_parameters",
	0x4469: "application_settings_old",
	0x44cd: "application_settings",
	0xfe0d: "encrypted_client_hello",
	0xff01: "renegotiation_info",
}

// ExtensionNames returns "0x0000 server_name" style labels, in order.
func ExtensionNames(vs []uint16) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		name, ok := extensionNames[v]

		switch {
		case IsGREASE(v):
			name = "GREASE"
		case !ok:
			name = "unknown"
		}

		out[i] = fmt.Sprintf("%04x %s", v, name)
	}

	return out
}
