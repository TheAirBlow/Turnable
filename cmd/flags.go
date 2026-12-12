package main

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/flags"
)

// newFlagsCommand creates the flags cobra command
func newFlagsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "flags",
		Short: "List runtime flags with their current values",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			printFlags()
		},
	}
}

// printFlags prints every registered flag with its value, type and default
func printFlags() {
	for _, f := range flags.List() {
		state := ""
		if f.Locked {
			state = ", locked"
		}
		fmt.Printf("%s=%s\n  %s, default %s%s\n  %s\n", f.Key, f.Value, f.Kind, f.Default, state, f.Description)
	}
}
