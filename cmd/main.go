// Command turnable runs Turnable as a client, server or service.
package main

import (
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/flags"
	_ "github.com/theairblow/turnable/pkg/init"
	"github.com/theairblow/turnable/pkg/version"
)

// main runs the specified command
func main() {
	var flagAssignments []string

	root := &cobra.Command{
		Use:           "turnable",
		Short:         "VPN core that tunnels traffic through TURN and SFU servers",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return applyFlagAssignments(flagAssignments)
		},
	}
	root.Version = version.String()
	root.SetVersionTemplate("{{.Version}}\n")

	root.PersistentFlags().StringArrayVarP(&flagAssignments, "flag", "f", nil, "set runtime flags, as key=value,key2=value2")

	root.AddCommand(newServerCommand())
	root.AddCommand(newClientCommand())
	root.AddCommand(newConfigCommand())
	root.AddCommand(newServiceCommand())
	root.AddCommand(newCacheDNSCommand())
	root.AddCommand(newUpdateCommand())
	root.AddCommand(newProbeCommand())
	root.AddCommand(newPlatformCommand())
	root.AddCommand(newFlagsCommand())

	if err := root.Execute(); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

// applyFlagAssignments loads flags from the environment, then applies -f/--flag on top
func applyFlagAssignments(raw []string) error {
	for _, errs := range flags.LoadEnv() {
		slog.Warn(errs.Error())
	}

	for _, r := range raw {
		for _, a := range flags.ParseAssignments(r) {
			if err := flags.Set(a.Key, a.Value); err != nil {
				return err
			}
		}
	}

	common.InitDataDir()
	return nil
}
