package main

import (
	"bytes"
	"context"
	"errors"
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
	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/flags"
	"github.com/theairblow/turnable/pkg/platform/vk"
	"github.com/theairblow/turnable/pkg/subscription"
)

// clientOptions holds CLI flags for the client subcommand
type clientOptions struct {
	config        string   // config URL, JSON file or file with a config URL
	listenAddrs   []string // local listen addresses, one per route
	server        string   // server to connect to, picked automatically when empty
	platform      string   // platform spec for config.ClientConfig.PlatformSpec, or list to print them all
	forcePlatform bool     // never switch away from the picked platform once its retries run out
	retries       *int     // overrides every platform's fallback.retries, nil to leave it alone
	option        string   // subscription connection to use, a list position or a name, or list to print them
	noInteractive bool     // disable interactive prompts
	verbose       bool     // enable debug logging
}

// newClientCommand creates the Client cobra command
func newClientCommand() *cobra.Command {
	opts := &clientOptions{}
	var retries int

	cmd := &cobra.Command{
		Use:   "client [config]",
		Short: "Run as a client",
		Long:  "Runs as a client. The config is a turnable:// URL, a subscription URL, a .json file or a file holding a URL, config.json by default. Pick a subscription's connection with -o, or interactively when it is omitted.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				opts.config = args[0]
			}
			if cmd.Flags().Changed("retries") {
				opts.retries = &retries
			}

			return clientMain(opts)
		},
	}

	cmd.Flags().StringArrayVarP(&opts.listenAddrs, "listen", "l", []string{"127.0.0.1:0"}, "local address for each route")
	cmd.Flags().StringVarP(&opts.server, "server", "s", "", "server to connect to, list prints them all")
	cmd.Flags().StringVarP(&opts.platform, "platform", "p", "", "platforms to try in order, comma separated. @ stands for the rest, list prints them all")
	cmd.Flags().BoolVar(&opts.forcePlatform, "force-platform", false, "stay on this platform when its retries run out")
	cmd.Flags().IntVarP(&retries, "retries", "r", 0, "override fallback.retries, -1 retries forever")
	cmd.Flags().StringVarP(&opts.option, "option", "o", "", "connection of a subscription as a list position or a name, list prints them all")
	cmd.Flags().BoolVarP(&opts.verbose, "verbose", "V", false, "log debug output")
	cmd.Flags().BoolVarP(&opts.noInteractive, "no-interactive", "i", false, "disable prompts")

	return cmd
}

// printServers lists every server a client config offers
func printServers(cfg *config.ClientConfig) {
	fmt.Println("Available servers:")
	for _, id := range cfg.ServerIDs() {
		fmt.Printf("  %s (%d platforms)\n", id, cfg.Servers[id].Platforms.Len())
	}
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
		if err := flags.Set("logging.min_level", "debug"); err != nil {
			return err
		}
	}

	if err := flags.Set("non_interactive", strconv.FormatBool(opts.noInteractive)); err != nil {
		return err
	}

	vk.StartBackgroundRefresh()

	raw, err := readClientConfig(opts.config)
	if err != nil {
		return err
	}

	if subscription.IsURL(raw) {
		if raw, err = resolveSubscription(string(raw), opts.option); err != nil {
			if errors.Is(err, errSubscriptionListed) {
				return nil
			}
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

	if opts.server == "list" {
		printServers(cfg)
		return nil
	}

	if opts.platform == "list" {
		printPlatforms(cfg)
		return nil
	}

	switcher, target, err := cfg.Switcher(opts.server, opts.platform, opts.forcePlatform, opts.retries)
	if err != nil {
		return err
	}

	client := engine.NewSwitchingClient(target, func(exhausted *config.ClientTarget) (*config.ClientTarget, error) {
		next, err := switcher.Next(exhausted)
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

	go func() {
		var last connection.ConnectEvent
		for ev := range client.Events() {
			last = ev
		}

		if errors.Is(last.Err, connection.ErrQuitAfterAuth) {
			slog.Info("authorized, disconnected as requested by quit_after_auth")
		} else {
			slog.Error("turnable client stopped", "error", last.Err)
		}
		cancel()
	}()

	<-ctx.Done()

	slog.Info("stopping turnable client")
	if client.IsRunning() {
		if err := client.Stop(); err != nil {
			return fmt.Errorf("failed to stop vpn client: %w", err)
		}
	}

	return nil
}
