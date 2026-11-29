package tcpsyn_test

import (
	"testing"

	"github.com/pasadizo-net/check/internal/domain/tcpsyn"
)

// linuxSYN builds an IPv4 SYN as Linux sends it: TTL 61 after 3 hops, DF,
// window 64240, options mss(1460),sok,ts,nop,ws(7).
func linuxSYN() []byte {
	ip := []byte{
		0x45, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x40, 0x00, 61, 0x06, 0x00, 0x00,
		10, 0, 0, 1, 10, 0, 0, 2,
	}
	tcp := []byte{
		0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0,
		0xa0, 0x02, 0xfa, 0xf0, 0, 0, 0, 0,
		2, 4, 0x05, 0xb4, // mss 1460
		4, 2, // sack ok
		8, 10, 0, 0, 0, 1, 0, 0, 0, 0, // timestamps
		1,       // nop
		3, 3, 7, // ws 7
	}

	pkt := make([]byte, 0, len(ip)+len(tcp))

	return append(append(pkt, ip...), tcp...)
}

func TestParseLinux(t *testing.T) {
	t.Parallel()

	s, err := tcpsyn.Parse(linuxSYN())
	if err != nil {
		t.Fatal(err)
	}

	checks := []struct {
		name      string
		got, want any
	}{
		{"ttl", s.TTL, 61},
		{"initial", s.InitialTTL, 64},
		{"hops", s.Hops, 3},
		{"df", s.DF, true},
		{"window", s.Window, 64240},
		{"mss", s.MSS, 1460},
		{"mtu", s.MTU, 1500},
		{"wscale", s.WScale, 7},
		{"layout", s.Layout, "mss,sok,ts,nop,ws"},
		{"os", s.OSGuess, tcpsyn.OSLinux},
	}

	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestParseShort(t *testing.T) {
	t.Parallel()

	if _, err := tcpsyn.Parse(linuxSYN()[:30]); err == nil {
		t.Fatal("want error for a truncated packet")
	}
}

func TestGuessWindows(t *testing.T) {
	t.Parallel()

	if got := tcpsyn.GuessOS(tcpsyn.InitialTTL(117), "mss,nop,ws,nop,nop,sok"); got != tcpsyn.OSWindows {
		t.Fatalf("got %s", got)
	}
}
