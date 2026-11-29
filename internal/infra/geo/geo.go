// Package geo looks up the country and autonomous system of an IP address in
// MaxMind-format (.mmdb) databases. It reads both the MaxMind GeoLite2 layout
// and the IPinfo Lite layout, so either free database works.
package geo

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/pasadizo-net/check/internal/domain/netinfo"
)

// Info is what the databases know about one address.
type Info struct {
	Country     string `json:"country,omitempty"`
	CountryName string `json:"country_name,omitempty"`
	City        string `json:"city,omitempty"`
	TimeZone    string `json:"time_zone,omitempty"`
	ASN         uint   `json:"asn,omitempty"`
	Org         string `json:"org,omitempty"`
	Hosting     bool   `json:"hosting"`
}

// Resolver reads one or two databases. A nil *Resolver answers nil.
type Resolver struct {
	dbs []*maxminddb.Reader
}

// Open opens the databases at the given paths; empty paths are skipped. It
// returns nil when no path is set.
func Open(paths ...string) (*Resolver, error) {
	r := &Resolver{dbs: nil}

	for _, p := range paths {
		if p == "" {
			continue
		}

		db, err := maxminddb.Open(p)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("open %s: %w", p, err), r.Close())
		}

		r.dbs = append(r.dbs, db)
	}

	if len(r.dbs) == 0 {
		return nil, nil //nolint:nilnil // no database configured is a valid state.
	}

	return r, nil
}

// Close closes the databases.
func (r *Resolver) Close() error {
	if r == nil {
		return nil
	}

	var errs []error
	for _, db := range r.dbs {
		errs = append(errs, db.Close())
	}

	return errors.Join(errs...)
}

// Lookup returns what the databases know about addr, or nil.
func (r *Resolver) Lookup(addr netip.Addr) *Info {
	if r == nil || !addr.IsValid() {
		return nil
	}

	addr = addr.Unmap()
	info := &Info{} //nolint:exhaustruct_v5 // filled field by field below.
	found := false

	for _, db := range r.dbs {
		var rec map[string]any // the two layouts differ, so decode generically.
		if err := db.Lookup(addr).Decode(&rec); err != nil || rec == nil {
			continue
		}

		found = true

		merge(info, rec)
	}

	if !found {
		return nil
	}

	info.Hosting = netinfo.IsHosting(info.Org)

	return info
}

func merge(info *Info, rec map[string]any) {
	setIfEmpty(&info.Country, str(rec, "country", "iso_code"), str(rec, "country_code"))
	setIfEmpty(&info.CountryName, str(rec, "country", "names", "en"), str(rec, "country"))
	setIfEmpty(&info.City, str(rec, "city", "names", "en"))
	setIfEmpty(&info.TimeZone, str(rec, "location", "time_zone"))
	setIfEmpty(&info.Org, str(rec, "autonomous_system_organization"), str(rec, "as_name"))

	if info.ASN == 0 {
		info.ASN = asn(rec)
	}
}

func setIfEmpty(dst *string, candidates ...string) {
	if *dst != "" {
		return
	}

	for _, c := range candidates {
		if c != "" {
			*dst = c

			return
		}
	}
}

// str walks nested maps and returns the string at the path, or "".
func str(m map[string]any, path ...string) string {
	var cur any = m

	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}

		cur = mm[p]
	}

	s, _ := cur.(string)

	return s
}

func asn(rec map[string]any) uint {
	switch v := rec["autonomous_system_number"].(type) {
	case uint64:
		return uint(v)
	case uint32:
		return uint(v)
	}

	if s, ok := rec["asn"].(string); ok {
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(s), "AS"), 10, 32)
		if err == nil {
			return uint(n)
		}
	}

	return 0
}
