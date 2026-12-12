package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/flags"
	"github.com/theairblow/turnable/pkg/subscription"
)

// printSubscription shows the subscription details and numbered options
func printSubscription(sub *subscription.Subscription) {
	title := sub.Title
	if common.IsNullOrWhiteSpace(title) {
		title = "Subscription"
	}

	fmt.Printf("%s\n", title)
	if sub.Total > 0 {
		fmt.Printf("  Traffic:  %s of %s used\n", formatBytes(sub.Used()), formatBytes(sub.Total))
	} else {
		fmt.Printf("  Traffic:  %s used, unlimited\n", formatBytes(sub.Used()))
	}
	if sub.Expire > 0 {
		fmt.Printf("  Expires:  %s\n", time.Unix(sub.Expire, 0).Format("2006-01-02 15:04"))
	}
	if sub.Filename != "" {
		fmt.Printf("  Profile:  %s\n", sub.Filename)
	}
	if sub.SupportURL != "" {
		fmt.Printf("  Support:  %s\n", sub.SupportURL)
	}
	if sub.WebPageURL != "" {
		fmt.Printf("  Web page: %s\n", sub.WebPageURL)
	}
	if sub.Announce != "" {
		fmt.Printf("  Notice:   %s\n", sub.Announce)
	}

	fmt.Println("\nAvailable connections:")
	for i, opt := range sub.Options {
		name := opt.Name
		if common.IsNullOrWhiteSpace(name) {
			name = "Connection " + strconv.Itoa(i+1)
		}
		fmt.Printf("  %d. %s\n", i+1, name)
	}
}

// formatBytes renders a byte count with a binary unit suffix
func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}

	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}

	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// optionRange renders the valid choices as [1] or [1-n]
func optionRange(n int) string {
	if n == 1 {
		return "[1]"
	}

	return fmt.Sprintf("[1-%d]", n)
}

// chooseSubscriptionOption prompts until the user picks a connection, returning its URL
func chooseSubscriptionOption(sub *subscription.Subscription) (string, error) {
	in := bufio.NewReader(os.Stdin)
	for {
		fmt.Printf("\nSelect a connection %s: ", optionRange(len(sub.Options)))
		line, err := in.ReadString('\n')
		line = strings.TrimSpace(line)

		if n, convErr := strconv.Atoi(line); convErr == nil && n >= 1 && n <= len(sub.Options) {
			return sub.Options[n-1].URL, nil
		}

		if err != nil {
			return "", fmt.Errorf("no connection selected: %w", err)
		}
		fmt.Println("Invalid choice")
	}
}

// errSubscriptionListed is returned after "-o list" printed a subscription's connections
var errSubscriptionListed = errors.New("subscription listed")

// pickSubscriptionOption returns the connection a -o value names, a list position starting at 1 or an exact name
func pickSubscriptionOption(sub *subscription.Subscription, option string) (string, error) {
	if n, err := strconv.Atoi(option); err == nil {
		if n < 1 || n > len(sub.Options) {
			return "", fmt.Errorf("option %d does not exist, the subscription has %d connections", n, len(sub.Options))
		}
		return sub.Options[n-1].URL, nil
	}

	for _, opt := range sub.Options {
		if opt.Name == option {
			return opt.URL, nil
		}
	}
	return "", fmt.Errorf("no connection named %q, use -o list to see them", option)
}

// resolveSubscription fetches the subscription at rawURL and returns the chosen turnable:// URL.
// An option is a list position or a name, "list" prints the connections and returns errSubscriptionListed,
// and an empty option asks interactively.
func resolveSubscription(rawURL, option string) ([]byte, error) {
	if option == "" && flags.Bool("non_interactive") {
		return nil, fmt.Errorf("subscriptions need -o <number|name> in non-interactive mode, -o list shows the connections")
	}

	sub, err := subscription.Fetch(context.Background(), rawURL, subscription.ModeCLI)
	if err != nil {
		return nil, err
	}

	if option == "list" {
		printSubscription(sub)
		return nil, errSubscriptionListed
	}

	var chosen string
	if option != "" {
		chosen, err = pickSubscriptionOption(sub, option)
	} else {
		printSubscription(sub)
		chosen, err = chooseSubscriptionOption(sub)
	}
	if err != nil {
		return nil, err
	}

	return []byte(chosen), nil
}
