package main

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
	_ "github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/flags"
	_ "github.com/theairblow/turnable/pkg/init"
	"github.com/theairblow/turnable/pkg/version"
)

// main runs the specified command
func main() {
	var flagAssignments []string

	root := &cobra.Command{
		Use:           "turnable",
		Short:         "VPN core for stealthy tunneling through TURN or via SFU",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return applyFlagAssignments(flagAssignments)
		},
	}
	root.Version = version.String()
	root.SetVersionTemplate("{{.Version}}\n")

	root.PersistentFlags().StringArrayVarP(&flagAssignments, "flag", "f", nil, "set a runtime flag as key=value (comma separated for several); \"list\" prints every flag")

	root.AddCommand(newServerCommand())
	root.AddCommand(newClientCommand())
	root.AddCommand(newConfigCommand())
	root.AddCommand(newServiceCommand())
	root.AddCommand(newCacheDNSCommand())
	root.AddCommand(newUpdateCommand())
	root.AddCommand(newProbeCommand())

	if err := root.Execute(); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

// applyFlagAssignments loads every registered flag's environment variable, then applies -f/--flag
// on top of it; "-f list" prints every flag and exits instead
func applyFlagAssignments(raw []string) error {
	for _, errs := range flags.LoadEnv() {
		slog.Warn(errs.Error())
	}

	for _, r := range raw {
		if strings.TrimSpace(r) == "list" {
			printFlags()
			os.Exit(0)
		}
	}

	for _, r := range raw {
		for _, a := range flags.ParseAssignments(r) {
			if err := flags.Set(a.Key, a.Value); err != nil {
				return err
			}
		}
	}

	return nil
}

// printFlags prints every registered flag with its current value, type and default
func printFlags() {
	fmt.Println("Available flags:")
	for _, f := range flags.List() {
		state := ""
		if f.Locked {
			state = " (locked)"
		}

		fmt.Printf("  %s=%s  [%s, default %s]%s  %s\n", f.Key, f.Value, f.Kind, f.Default, state, f.Description)
	}
}
