package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"

	"github.com/carlmjohnson/versioninfo"
	"github.com/pasadizo-net/check/internal/infra/config"
	"github.com/pasadizo-net/check/internal/infra/dnsleak"
	"github.com/pasadizo-net/check/internal/infra/geo"
	"github.com/pasadizo-net/check/internal/infra/httpapi"
	"github.com/urfave/cli/v3"
)

func configFlag() *cli.StringFlag {
	return &cli.StringFlag{ //nolint:exhaustruct_v5 // library defaults for the rest.
		Name:    "config",
		Aliases: []string{"c"},
		Usage:   "path to a TOML config file",
		Sources: cli.EnvVars(config.EnvPrefix + "CONFIG"),
	}
}

func serveCommand() *cli.Command {
	return &cli.Command{ //nolint:exhaustruct_v5 // library defaults for the rest.
		Name:   "serve",
		Usage:  "run the HTTPS, HTTP/3 and DNS listeners",
		Flags:  []cli.Flag{configFlag()},
		Action: serve,
	}
}

func configCommand() *cli.Command {
	return &cli.Command{ //nolint:exhaustruct_v5 // library defaults for the rest.
		Name:  "config",
		Usage: "print the loaded configuration",
		Flags: []cli.Flag{configFlag()},
		Action: func(_ context.Context, cmd *cli.Command) error {
			cfg, err := config.Load(cmd.String("config"))
			if err != nil {
				return fmt.Errorf("config: %w", err)
			}

			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")

			return enc.Encode(cfg)
		},
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		lvl = slog.LevelInfo
	}

	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})) //nolint:exhaustruct_v5 // defaults.
}

func serve(ctx context.Context, cmd *cli.Command) error {
	cfg, err := config.Load(cmd.String("config"))
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	logger := newLogger(cfg.Log.Level)
	slog.SetDefault(logger)

	geoResolver, err := geo.Open(cfg.Geo.CountryDB, cfg.Geo.ASNDB)
	if err != nil {
		return fmt.Errorf("geo: %w", err)
	}
	defer func() { _ = geoResolver.Close() }()

	var dnsServer *dnsleak.Server

	if cfg.DNS.Enabled {
		dnsCfg := dnsleak.Config{
			Listen: cfg.DNS.Listen,
			Zone:   cfg.DNS.Zone,
			IPv4:   netip.Addr{},
			IPv6:   netip.Addr{},
			NS:     cfg.DNS.NS,
		}

		if dnsCfg.IPv4, err = parseOptionalAddr(cfg.DNS.IPv4); err != nil {
			return fmt.Errorf("dns.ipv4: %w", err)
		}

		if dnsCfg.IPv6, err = parseOptionalAddr(cfg.DNS.IPv6); err != nil {
			return fmt.Errorf("dns.ipv6: %w", err)
		}

		dnsServer = dnsleak.New(dnsCfg, logger)
	}

	if !cfg.TLSEnabled() {
		logger.WarnContext(ctx, "no certificate configured: plaintext only, no TLS/HTTP2/HTTP3 checks",
			"use", "local development")
	}

	srv, err := httpapi.New(cfg, geoResolver, dnsServer, logger, versioninfo.Short())
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}

	return srv.Run(ctx) //nolint:wrapcheck // Run already names the failing listener.
}

func parseOptionalAddr(s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}

	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse address: %w", err)
	}

	return a, nil
}
