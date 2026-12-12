package main

import "github.com/spf13/cobra"

// newPlatformCommand creates the platform cobra command, holding platform specific subcommands
func newPlatformCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "platform",
		Short: "Platform specific commands",
	}

	cmd.AddCommand(newVKCommand())
	return cmd
}
