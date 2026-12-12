package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/flags"
	"github.com/theairblow/turnable/pkg/platform/vk"
)

// serverOptions holds CLI flags for the server subcommand
type serverOptions struct {
	configPath string // server config path
	verbose    bool   // enable debug logging
}

// newServerCommand creates the server cobra command
func newServerCommand() *cobra.Command {
	opts := &serverOptions{}

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run as a server",
		RunE: func(cmd *cobra.Command, args []string) error {
			return serverMain(opts)
		},
	}

	cmd.Flags().StringVarP(&opts.configPath, "config", "c", "config.json", "server config path")
	cmd.Flags().BoolVarP(&opts.verbose, "verbose", "V", false, "log debug output")
	return cmd
}

// serverMain runs the server command
func serverMain(opts *serverOptions) error {
	if opts.verbose {
		if err := flags.Set("logging.min_level", "debug"); err != nil {
			return err
		}
	}

	if err := flags.Set("non_interactive", "true"); err != nil {
		return err
	}

	vk.StartBackgroundRefresh()

	configData, err := os.ReadFile(opts.configPath)
	if err != nil {
		return fmt.Errorf("failed to read config json file: %w", err)
	}

	serversConfig, err := config.ParseServersConfig(configData)
	if err != nil {
		return fmt.Errorf("failed to parse config json file: %w", err)
	}

	slog.Info("starting turnable servers")

	var servers []*engine.TurnableServer

	for serverKey := range serversConfig.Servers {
		server, err := startConfiguredServer(&serversConfig, serverKey)
		if err != nil {
			stopServers(servers)
			return err
		}

		servers = append(servers, server)
		slog.Info("started server instance", "server", serverKey)
	}

	slog.Info("all turnable servers started")

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	<-sigCh
	slog.Warn("CTRL+C received, stopping gracefully...")
	go func() {
		<-sigCh
		slog.Error("CTRL+C received, forcibly exiting...")
		os.Exit(130)
	}()

	slog.Info("stopping turnable servers")
	stopServers(servers)

	return nil
}

// startConfiguredServer builds and starts one server of a servers config
func startConfiguredServer(cfg *config.ServersConfig, serverKey string) (*engine.TurnableServer, error) {
	serverConfig, err := cfg.GetServerConfig(serverKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get config for server %q: %w", serverKey, err)
	}

	providerConfig, err := cfg.GetProvider(serverConfig.Provider)
	if err != nil {
		return nil, fmt.Errorf("failed to get provider for server %q: %w", serverKey, err)
	}

	if err := providerConfig.Update(cfg.Providers[serverConfig.Provider]); err != nil {
		return nil, fmt.Errorf("failed to update provider for server %q: %w", serverKey, err)
	}

	server := engine.NewTurnableServer(serverKey, serverConfig, providerConfig)
	if err := server.Start(); err != nil {
		return nil, fmt.Errorf("failed to start server %q: %w", serverKey, err)
	}

	return server, nil
}

// stopServers stops every server, logging the ones that fail
func stopServers(servers []*engine.TurnableServer) {
	for _, server := range servers {
		if err := server.Stop(); err != nil {
			slog.Error("failed to stop server", "error", err)
		}
	}
}
