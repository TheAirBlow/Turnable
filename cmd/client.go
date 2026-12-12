package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/flags"
)

// retriesUnset marks that -r/--retries was not passed, so the config's own fallback.retries applies
const retriesUnset = -2

// clientOptions holds CLI flags for the client subcommand
type clientOptions struct {
	config        string   // config URL, JSON file or file with a config URL
	listenAddrs   []string // local listen addresses, one per route
	server        string   // server to connect to, picked automatically when empty
	platform      string   // platform spec (see config.ClientConfig.PlatformSpec), or "list" to print all of them
	forcePlatform bool     // never switch away from the picked platform once its retries run out
	retries       int      // overrides every platform's fallback.retries, retriesUnset to leave it alone
	noInteractive bool     // disable interactive prompts
	verbose       bool     // enable debug logging
}

// newClientCommand creates the Client cobra command
func newClientCommand() *cobra.Command {
	opts := &clientOptions{}

	cmd := &cobra.Command{
		Use:   "client [config]",
		Short: "Run in client mode",
		Long:  "Run in client mode. The config is a turnable:// URL, an http(s):// subscription URL (interactive mode only), a path to a .json file, or a path to a file holding a single-line URL. Defaults to config.json.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				opts.config = args[0]
			}

			return clientMain(opts)
		},
	}

	cmd.Flags().StringArrayVarP(&opts.listenAddrs, "listen", "l", []string{"127.0.0.1:0"}, "local listen addresses, one per route")
	cmd.Flags().StringVarP(&opts.server, "server", "s", "", "server to connect to")
	cmd.Flags().StringVarP(&opts.platform, "platform", "p", "", "platform(s) to connect through, comma separated and tried in that order, \"@\" for the rest by priority, or \"list\" to print every available one")
	cmd.Flags().BoolVar(&opts.forcePlatform, "force-platform", false, "never switch to another platform once this one runs out of retries")
	cmd.Flags().IntVarP(&opts.retries, "retries", "r", retriesUnset, "override every platform's fallback.retries (-1 retries forever)")
	cmd.Flags().BoolVarP(&opts.verbose, "verbose", "V", false, "enable verbose debug logging")
	cmd.Flags().BoolVarP(&opts.noInteractive, "no-interactive", "i", false, "disable interactive mode")

	return cmd
}

// printPlatforms lists every server and platform entry a client config offers
func printPlatforms(cfg *config.ClientConfig) {
	fmt.Println("Available servers and platforms:")
	for _, c := range cfg.Choices() {
		entry := cfg.Entry(c)
		fmt.Printf("  %s/%s (%s) priority=%d\n", c.ServerID, c.EntryID, entry.Platform, entry.Priority)
	}
}

// readClientConfig loads config content from a URL, a JSON file or a file with a single-line URL
func readClientConfig(arg string) ([]byte, error) {
	if common.IsNullOrWhiteSpace(arg) {
		arg = "config.json"
	}

	if strings.Contains(arg, "://") {
		return []byte(arg), nil
	}

	data, err := os.ReadFile(arg)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	if !strings.EqualFold(filepath.Ext(arg), ".json") && bytes.ContainsRune(bytes.TrimSpace(data), '\n') {
		return nil, fmt.Errorf("%s is not a .json file and does not contain a single-line config URL", arg)
	}

	return data, nil
}

// clientMain runs the client command
func clientMain(opts *clientOptions) error {
	if opts.verbose {
		common.SetLogLevel(int(slog.LevelDebug))
	}

	if err := flags.Set("non_interactive", strconv.FormatBool(opts.noInteractive)); err != nil {
		return err
	}

	raw, err := readClientConfig(opts.config)
	if err != nil {
		return err
	}

	if isSubscriptionURL(raw) {
		if raw, err = resolveSubscription(string(raw)); err != nil {
			return err
		}
	}

	cfg, err := config.ParseClientConfig(raw)
	if err != nil {
		return fmt.Errorf("failed to parse config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("failed to validate connection URL: %w", err)
	}

	if opts.platform == "list" {
		printPlatforms(cfg)
		return nil
	}

	var retriesOverride *int
	if opts.retries != retriesUnset {
		retriesOverride = &opts.retries
	}

	target, nextTarget, err := cfg.Switcher(opts.server, opts.platform, opts.forcePlatform, retriesOverride)
	if err != nil {
		return err
	}

	client := engine.NewSwitchingClient(target, func(exhausted *config.ClientTarget) (*config.ClientTarget, error) {
		next, err := nextTarget(exhausted)
		if err == nil {
			slog.Warn("platform ran out of retries, switching", "from_server", exhausted.ServerID, "from_platform", exhausted.EntryID, "to_server", next.ServerID, "to_platform", next.EntryID)
		}
		return next, err
	})
	if err := client.Start(opts.listenAddrs); err != nil {
		return fmt.Errorf("failed to start vpn client: %w", err)
	}

	slog.Info("turnable client started", "routes", len(target.Routes), "connection_type", target.Type, "server", target.ServerID, "platform", target.EntryID, "listen", opts.listenAddrs)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	go func() {
		<-sigCh
		slog.Warn("shutdown signal received, stopping gracefully; press Ctrl+C again to force exit")
		cancel()

		<-sigCh
		slog.Error("second shutdown signal received, forcing immediate exit")
		os.Exit(130)
	}()

	<-ctx.Done()

	slog.Info("stopping turnable client")
	if err := client.Stop(); err != nil {
		return fmt.Errorf("failed to stop vpn client: %w", err)
	}

	return nil
}
