package capture

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/textproto"
	"strconv"
	"strings"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	h2Preface      = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	hpackTableSize = 65536
	maxFrames      = 32
)

// H2Setting is one entry of the client's first SETTINGS frame.
type H2Setting struct {
	ID    uint16 `json:"id"`
	Name  string `json:"name"`
	Value uint32 `json:"value"`
}

// HTTP2 is the HTTP/2 fingerprint of a client: what it sends before and in
// its first request. The Akamai field uses the format from the Akamai paper
// "Passive Fingerprinting of HTTP/2 Clients".
type HTTP2 struct {
	Akamai       string      `json:"akamai"`
	Settings     []H2Setting `json:"settings"`
	WindowUpdate uint32      `json:"window_update"`
	Priorities   []string    `json:"priorities"`
	PseudoOrder  string      `json:"pseudo_order"`
	HeaderOrder  []string    `json:"header_order"`
}

// ParseHTTP2 reads the client side of an HTTP/2 connection from its first
// bytes. It returns false when the bytes do not hold a complete first request.
func ParseHTTP2(data []byte) (*HTTP2, bool) {
	rest, ok := bytes.CutPrefix(data, []byte(h2Preface))
	if !ok {
		return nil, false
	}

	fr := http2.NewFramer(io.Discard, bytes.NewReader(rest))
	fr.ReadMetaHeaders = hpack.NewDecoder(hpackTableSize, nil)

	out := &HTTP2{} //nolint:exhaustruct_v5 // filled frame by frame below.
	sawSettings := false

	for range maxFrames {
		f, err := fr.ReadFrame()
		if err != nil {
			return nil, false
		}

		switch f := f.(type) {
		case *http2.SettingsFrame:
			if sawSettings || f.IsAck() {
				continue
			}

			sawSettings = true

			_ = f.ForeachSetting(func(s http2.Setting) error {
				out.Settings = append(out.Settings, H2Setting{ID: uint16(s.ID), Name: s.ID.String(), Value: s.Val})

				return nil
			})
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 && out.WindowUpdate == 0 {
				out.WindowUpdate = f.Increment
			}
		case *http2.PriorityFrame:
			out.Priorities = append(out.Priorities, priorityString(f.StreamID, f.PriorityParam))
		case *http2.MetaHeadersFrame:
			fillHeaders(out, f)
			out.Akamai = akamai(out)

			return out, true
		}
	}

	return nil, false
}

func priorityString(stream uint32, p http2.PriorityParam) string {
	excl := 0
	if p.Exclusive {
		excl = 1
	}

	return fmt.Sprintf("%d:%d:%d:%d", stream, excl, p.StreamDep, int(p.Weight)+1)
}

func fillHeaders(out *HTTP2, f *http2.MetaHeadersFrame) {
	var pseudo []string

	for _, hf := range f.Fields {
		if name, ok := strings.CutPrefix(hf.Name, ":"); ok {
			if name != "" {
				pseudo = append(pseudo, name[:1])
			}

			continue
		}

		out.HeaderOrder = append(out.HeaderOrder, hf.Name)
	}

	out.PseudoOrder = strings.Join(pseudo, ",")

	if f.HasPriority() {
		out.Priorities = append(out.Priorities, priorityString(f.StreamID, f.Priority))
	}
}

func akamai(h *HTTP2) string {
	settings := make([]string, len(h.Settings))
	for i, s := range h.Settings {
		settings[i] = fmt.Sprintf("%d:%d", s.ID, s.Value)
	}

	window := "00"
	if h.WindowUpdate != 0 {
		window = strconv.FormatUint(uint64(h.WindowUpdate), 10)
	}

	prio := "0"
	if len(h.Priorities) > 0 {
		prio = strings.Join(h.Priorities, ",")
	}

	return strings.Join([]string{strings.Join(settings, ";"), window, prio, h.PseudoOrder}, "|")
}

// HTTP1HeaderOrder returns the header names of the first HTTP/1 request in
// data, in the order and spelling the client sent them.
func HTTP1HeaderOrder(data []byte) []string {
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(data)))

	if _, err := r.ReadLine(); err != nil {
		return nil
	}

	var names []string

	for {
		line, err := r.ReadLine()
		if err != nil || line == "" {
			return names
		}

		if name, _, ok := strings.Cut(line, ":"); ok {
			names = append(names, name)
		}
	}
}
