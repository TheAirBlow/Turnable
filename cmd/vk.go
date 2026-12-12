package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/theairblow/turnable/pkg/flags"
	"github.com/theairblow/turnable/pkg/platform/vk"
)

// newVKCommand creates the vk platform cobra command, holding its account management subcommands
func newVKCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vk",
		Short: "VK platform account management",
	}

	cmd.AddCommand(newVKLoginCommand())
	cmd.AddCommand(newVKAccountsCommand())
	cmd.AddCommand(newVKDeleteCommand())
	cmd.AddCommand(newVKReorderCommand())
	cmd.AddCommand(newVKRefreshCommand())
	return cmd
}

// newVKLoginCommand creates the "vk login" cobra command
func newVKLoginCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Add a VK account by logging in through a browser",
		RunE: func(cmd *cobra.Command, args []string) error {
			acct, err := vk.Login(context.Background())
			if err != nil {
				return err
			}
			fmt.Printf("Logged in as %s (%s)\n", acct.Name, acct.ID)
			return nil
		},
	}
}

// newVKAccountsCommand creates the "vk accounts" cobra command
func newVKAccountsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "accounts",
		Short: "List logged in VK accounts",
		RunE: func(cmd *cobra.Command, args []string) error {
			accounts, err := vk.ListAccounts()
			if err != nil {
				return err
			}

			if len(accounts) == 0 {
				fmt.Println("No VK accounts logged in, see 'turnable platform vk login'")
				return nil
			}

			for i, acct := range accounts {
				status := "fresh"
				if acct.Stale(24 * time.Hour) {
					status = "stale"
				}
				if acct.Bad != "" {
					status = "bad: " + acct.Bad
				}
				fmt.Printf("%2d. %-16s %-24s last refreshed %-20s %s\n",
					i+1, acct.ID, acct.Name, relativeTime(acct.LastRefresh), status)
			}
			return nil
		},
	}
}

// newVKDeleteCommand creates the "vk delete" cobra command
func newVKDeleteCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "delete [id]",
		Short: "Delete a logged in VK account",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := ""
			if len(args) > 0 {
				id = args[0]
			}

			if id == "" {
				if flags.Bool("non_interactive") {
					return fmt.Errorf("account id is required in non-interactive mode")
				}

				accounts, err := vk.ListAccounts()
				if err != nil {
					return err
				}
				if len(accounts) == 0 {
					fmt.Println("No VK accounts logged in")
					return nil
				}

				choices := make([]string, len(accounts))
				for i, acct := range accounts {
					choices[i] = acct.ID
					fmt.Printf("  %s  %s\n", acct.ID, acct.Name)
				}
				id = promptChoice(bufio.NewReader(os.Stdin), "Account id to delete", choices, choices[0])
			}

			removed, err := vk.DeleteAccount(id)
			if err != nil {
				return err
			}
			if !removed {
				return fmt.Errorf("account %q not found", id)
			}

			fmt.Printf("Deleted account %s\n", id)
			return nil
		},
	}
}

// newVKReorderCommand creates the "vk reorder" cobra command
func newVKReorderCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "reorder [id...]",
		Short: "Change the order VK accounts are tried in",
		Long:  "Moves the listed accounts to the front in the given order, the others keep their order after them. Without arguments, asks for the new order by list position.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				if flags.Bool("non_interactive") {
					return fmt.Errorf("account ids are required in non-interactive mode")
				}

				accounts, err := vk.ListAccounts()
				if err != nil {
					return err
				}
				if len(accounts) < 2 {
					fmt.Println("Nothing to reorder")
					return nil
				}

				for i, acct := range accounts {
					fmt.Printf("  %d. %s  %s\n", i+1, acct.ID, acct.Name)
				}
				fmt.Print("New order, list positions separated by spaces or commas: ")
				line, err := bufio.NewReader(os.Stdin).ReadString('\n')
				if err != nil && line == "" {
					return fmt.Errorf("no order given: %w", err)
				}

				for _, field := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' }) {
					n, convErr := strconv.Atoi(field)
					if convErr != nil || n < 1 || n > len(accounts) {
						return fmt.Errorf("invalid list position %q", field)
					}
					args = append(args, accounts[n-1].ID)
				}
			}

			if err := vk.ReorderAccounts(args); err != nil {
				return err
			}

			fmt.Println("Accounts reordered")
			return nil
		},
	}
}

// newVKRefreshCommand creates the "vk refresh" cobra command
func newVKRefreshCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "refresh",
		Short: "Refresh the cookies of every logged in VK account",
		RunE: func(cmd *cobra.Command, args []string) error {
			results, err := vk.RefreshAll(context.Background())
			if err != nil {
				return err
			}

			if len(results) == 0 {
				fmt.Println("No VK accounts logged in")
				return nil
			}

			failed := 0
			for _, result := range results {
				if result.Error != nil {
					failed++
					fmt.Printf("%-16s %-24s failed: %v\n", result.Account.ID, result.Account.Name, result.Error)
					continue
				}
				fmt.Printf("%-16s %-24s refreshed\n", result.Account.ID, result.Account.Name)
			}

			if failed > 0 {
				return fmt.Errorf("%d of %d accounts failed to refresh", failed, len(results))
			}
			return nil
		},
	}
}

// relativeTime formats a unix timestamp as a short relative duration, "never" for zero
func relativeTime(unix int64) string {
	if unix == 0 {
		return "never"
	}
	return time.Since(time.Unix(unix, 0)).Round(time.Second).String() + " ago"
}
