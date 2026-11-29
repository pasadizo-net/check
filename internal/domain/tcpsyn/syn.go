// Package tcpsyn parses the IP and TCP headers of a client's SYN packet and
// derives a passive OS fingerprint from them (in the spirit of p0f).
package tcpsyn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// ErrShort is returned when the packet is too short for its own headers.
var ErrShort = errors.New("tcpsyn: packet too short")

// ErrVersion is returned for an IP version other than 4 or 6.
var ErrVersion = errors.New("tcpsyn: unknown IP version")

const (
	ipv4MinHeader = 20
	ipv6Header    = 40
	tcpMinHeader  = 20
	ipv4Overhead  = 40 // IPv4 + TCP headers without options
	ipv6Overhead  = 60 // IPv6 + TCP headers without options
)

// TCP option kinds.
const (
	optEOL  = 0
	optNOP  = 1
	optMSS  = 2
	optWS   = 3
	optSACK = 4
	optTS   = 8
)

// SYN is what the client's SYN tells about its network stack.
type SYN struct {
	IPVersion  int    `json:"ip_version"`
	TTL        int    `json:"ttl"`
	InitialTTL int    `json:"initial_ttl"`
	Hops       int    `json:"hops"`
	DF         bool   `json:"df"`
	Window     int    `json:"window"`
	MSS        int    `json:"mss"`
	WScale     int    `json:"wscale"`
	SACK       bool   `json:"sack"`
	Timestamps bool   `json:"timestamps"`
	Layout     string `json:"layout"`
	MTU        int    `json:"mtu"`
	OSGuess    string `json:"os_guess"`
	Signature  string `json:"signature"`
}

// Parse reads a SYN that starts with its IP header.
func Parse(pkt []byte) (SYN, error) {
	var s SYN

	if len(pkt) < 1 {
		return s, ErrShort
	}

	var tcp []byte

	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < ipv4MinHeader || len(pkt) < ihl+tcpMinHeader {
			return s, ErrShort
		}

		s.IPVersion = 4
		s.TTL = int(pkt[8])
		s.DF = pkt[6]&0x40 != 0
		tcp = pkt[ihl:]
	case 6:
		if len(pkt) < ipv6Header+tcpMinHeader {
			return s, ErrShort
		}

		s.IPVersion = 6
		s.TTL = int(pkt[7])
		s.DF = true // IPv6 routers never fragment.
		tcp = pkt[ipv6Header:]
	default:
		return s, ErrVersion
	}

	dataOff := int(tcp[12]>>4) * 4
	if dataOff < tcpMinHeader || len(tcp) < dataOff {
		return s, ErrShort
	}

	s.Window = int(binary.BigEndian.Uint16(tcp[14:16]))
	s.WScale = -1
	s.Layout = parseOptions(tcp[tcpMinHeader:dataOff], &s)

	s.InitialTTL = InitialTTL(s.TTL)
	s.Hops = s.InitialTTL - s.TTL

	if s.MSS > 0 {
		if s.IPVersion == 4 {
			s.MTU = s.MSS + ipv4Overhead
		} else {
			s.MTU = s.MSS + ipv6Overhead
		}
	}

	s.OSGuess = GuessOS(s.InitialTTL, s.Layout)
	s.Signature = fmt.Sprintf("%d:%d:%d:%d,%d:%s", s.IPVersion, s.InitialTTL, s.MSS, s.Window, s.WScale, s.Layout)

	return s, nil
}

func parseOptions(opts []byte, s *SYN) string {
	var layout []string

	for i := 0; i < len(opts); {
		kind := opts[i]

		switch kind {
		case optEOL:
			layout = append(layout, fmt.Sprintf("eol+%d", len(opts)-i-1))

			return strings.Join(layout, ",")
		case optNOP:
			layout = append(layout, "nop")
			i++

			continue
		}

		if i+1 >= len(opts) {
			break
		}

		size := int(opts[i+1])
		if size < 2 || i+size > len(opts) {
			break
		}

		body := opts[i+2 : i+size]

		switch kind {
		case optMSS:
			layout = append(layout, "mss")

			if len(body) == 2 {
				s.MSS = int(binary.BigEndian.Uint16(body))
			}
		case optWS:
			layout = append(layout, "ws")

			if len(body) == 1 {
				s.WScale = int(body[0])
			}
		case optSACK:
			layout = append(layout, "sok")
			s.SACK = true
		case optTS:
			layout = append(layout, "ts")
			s.Timestamps = true
		default:
			layout = append(layout, fmt.Sprintf("?%d", kind))
		}

		i += size
	}

	return strings.Join(layout, ",")
}

// InitialTTL returns the most likely TTL the sender started with: the
// smallest common default that is not below the observed value.
func InitialTTL(ttl int) int {
	for _, d := range []int{32, 64, 128, 255} {
		if ttl <= d {
			return d
		}
	}

	return 255
}

// OS family names used by GuessOS. The frontend compares them with the
// operating system the browser reports.
const (
	OSWindows = "Windows"
	OSLinux   = "Linux/Android"
	OSApple   = "macOS/iOS"
	OSUnix    = "Unix-like"
	OSDevice  = "Network device"
	OSUnknown = "Unknown"
)

// GuessOS names the likely OS family from the initial TTL and the TCP option
// layout. It is a coarse guess, good enough to notice that a Windows browser
// arrived through a Linux server.
func GuessOS(initialTTL int, layout string) string {
	switch initialTTL {
	case 128:
		return OSWindows
	case 255:
		return OSDevice
	case 64:
		switch {
		case strings.HasPrefix(layout, "mss,sok,ts,nop,ws"), strings.HasPrefix(layout, "mss,nop,nop,sok,nop,ws"):
			return OSLinux
		case strings.HasPrefix(layout, "mss,nop,ws,nop,nop,ts,sok"):
			return OSApple
		default:
			return OSUnix
		}
	default:
		return OSUnknown
	}
}
