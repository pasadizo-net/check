// Package cmd holds the command tree of pasadizo-check.
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"
)

// Execute runs the command line and exits non-zero on error.
func Execute() {
	root := &cli.Command{ //nolint:exhaustruct_v5 // library defaults for the rest.
		Name:    "pasadizo-check",
		Usage:   "backend of the Pasadizo leak and detection check page",
		Version: versioninfo.Short(),
		Commands: []*cli.Command{
			serveCommand(),
			configCommand(),
		},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	err := root.Run(ctx, os.Args)

	stop()

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
