package fingerprint_test

import (
	"strings"
	"testing"

	"github.com/pasadizo-net/check/internal/domain/fingerprint"
)

// chromeHello is the Chrome ClientHello from the JA4 specification's example
// (FoxIO JA4 README), with GREASE values added where Chrome sends them.
func chromeHello() fingerprint.Hello {
	return fingerprint.Hello{
		QUIC:       false,
		ServerName: "example.com",
		Versions:   []uint16{0x2a2a, 0x0304, 0x0303},
		Ciphers: []uint16{
			0x8a8a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
		},
		Extensions: []uint16{
			0x1a1a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005,
			0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x4469, 0x0015, 0x3a3a,
		},
		Curves:  []uint16{0x0a0a, 0x001d, 0x0017, 0x0018},
		Points:  []uint8{0},
		SigAlgs: []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		ALPN:    []string{"h2", "http/1.1"},
	}
}

func TestJA4MatchesSpecExample(t *testing.T) {
	t.Parallel()

	got := fingerprint.Compute(chromeHello())

	const want = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	if got.JA4 != want {
		t.Fatalf("JA4 = %s, want %s\nraw = %s", got.JA4, want, got.JA4Raw)
	}

	if !got.GREASE {
		t.Fatal("GREASE not detected")
	}
}

func TestJA3IgnoresGREASE(t *testing.T) {
	t.Parallel()

	got := fingerprint.Compute(chromeHello())
	if strings.Contains(got.JA3, "2570") || strings.Contains(got.JA3, "6682") {
		t.Fatalf("JA3 keeps GREASE values: %s", got.JA3)
	}

	if !strings.HasPrefix(got.JA3, "771,4865-4866-4867-49195-") {
		t.Fatalf("unexpected JA3 start: %s", got.JA3)
	}
}

func TestJA4QUICAndNoALPN(t *testing.T) {
	t.Parallel()

	h := chromeHello()
	h.QUIC = true
	h.ServerName = ""
	h.ALPN = nil

	got := fingerprint.Compute(h)
	if !strings.HasPrefix(got.JA4, "q13i151600_") {
		t.Fatalf("JA4 prefix = %s", got.JA4)
	}
}

func TestIsGREASE(t *testing.T) {
	t.Parallel()

	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		if !fingerprint.IsGREASE(v) {
			t.Errorf("%04x should be GREASE", v)
		}
	}

	for _, v := range []uint16{0x0a1a, 0x1301, 0x0000} {
		if fingerprint.IsGREASE(v) {
			t.Errorf("%04x should not be GREASE", v)
		}
	}
}
