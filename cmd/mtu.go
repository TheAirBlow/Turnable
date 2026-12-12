package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/subscription"
)

// newConfigMTUCommand creates the config mtu cobra command
func newConfigMTUCommand() *cobra.Command {
	var option string

	cmd := &cobra.Command{
		Use:   "mtu [client_config] <base_mtu>",
		Short: "Print the MTU left for tunneled traffic",
		Long: "Prints each layer's overhead, the largest datagram a UDP route carries and the WireGuard MTU to use. " +
			"Without a client config, a TURN platform with no cloak is assumed.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) < 1 || len(args) > 2 {
				return errors.New("expected [client_config] <base_mtu>")
			}
			base, err := strconv.Atoi(args[len(args)-1])
			if err != nil || base < 576 || base > 65535 {
				return fmt.Errorf("invalid base MTU %q", args[len(args)-1])
			}

			if len(args) == 1 {
				r, err := engine.ComputeMTU(config.TypeRelay, nil, "", base)
				if err != nil {
					return err
				}
				printMTU([]engine.MTUReport{r})
				return nil
			}

			raw, err := readClientConfig(args[0])
			if err != nil {
				return err
			}
			if subscription.IsURL(raw) {
				if raw, err = resolveSubscription(string(raw), option); err != nil {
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
				return fmt.Errorf("failed to validate config: %w", err)
			}

			reports, err := engine.ClientMTU(cfg, base)
			if err != nil {
				return err
			}
			printMTU(reports)
			return nil
		},
	}

	cmd.Flags().StringVarP(&option, "option", "o", "", "connection of a subscription as a list position or a name, list prints them all")
	return cmd
}

// printMTU prints each report's breakdown and the worst case across them
func printMTU(reports []engine.MTUReport) {
	worst := reports[0].Datagram
	for i, r := range reports {
		if i > 0 {
			fmt.Println()
		}
		if r.ServerID != "" {
			fmt.Printf("%s / %s\n", r.ServerID, r.EntryID)
		}
		fmt.Printf("  %-18s %5d\n", "link", r.LinkMTU)
		for _, l := range r.Layers {
			fmt.Printf("  %-18s %5s\n", l.Name, "-"+strconv.Itoa(l.Overhead))
		}
		fmt.Printf("  %s\n  %-18s %5d\n", strings.Repeat("-", 24), "datagram", r.Datagram)
		worst = min(worst, r.Datagram)
	}

	fmt.Println()
	if len(reports) > 1 {
		fmt.Printf("Largest datagram on every platform: %d\n", worst)
	} else {
		fmt.Printf("Largest datagram: %d\n", worst)
	}
	fmt.Printf("WireGuard MTU: %d\n", worst-engine.WireGuardOverhead)
}
