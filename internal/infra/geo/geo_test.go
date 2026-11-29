package geo //nolint:testpackage // tests the unexported record merging.

import (
	"net/netip"
	"testing"
)

func TestMergeGeoLite2Layout(t *testing.T) {
	t.Parallel()

	var info Info

	merge(&info, map[string]any{
		"country":  map[string]any{"iso_code": "DE", "names": map[string]any{"en": "Germany"}},
		"city":     map[string]any{"names": map[string]any{"en": "Falkenstein"}},
		"location": map[string]any{"time_zone": "Europe/Berlin"},
	})
	merge(&info, map[string]any{
		"autonomous_system_number":       uint64(24940),
		"autonomous_system_organization": "Hetzner Online GmbH",
	})

	want := Info{
		Country: "DE", CountryName: "Germany", City: "Falkenstein", TimeZone: "Europe/Berlin",
		ASN: 24940, Org: "Hetzner Online GmbH", Hosting: false,
	}
	if info != want {
		t.Fatalf("got %+v\nwant %+v", info, want)
	}
}

func TestMergeIPinfoLiteLayout(t *testing.T) {
	t.Parallel()

	var info Info

	merge(&info, map[string]any{
		"country":      "Iran",
		"country_code": "IR",
		"asn":          "AS206065",
		"as_name":      "Pasargad Arian",
	})

	if info.Country != "IR" || info.CountryName != "Iran" || info.ASN != 206065 || info.Org != "Pasargad Arian" {
		t.Fatalf("got %+v", info)
	}
}

func TestNilResolver(t *testing.T) {
	t.Parallel()

	r, err := Open("", "")
	if err != nil || r != nil {
		t.Fatalf("Open with no paths = %v, %v", r, err)
	}

	var nilResolver *Resolver
	if nilResolver.Lookup(netip.MustParseAddr("192.0.2.1")) != nil {
		t.Fatal("a nil resolver must answer nil")
	}
}
