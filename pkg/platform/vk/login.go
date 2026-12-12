package vk

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/theairblow/turnable/pkg/flags"
)

// Login asks the user to paste the value of VK's "p" cookie from DevTools and stores the
// resulting account
func Login(ctx context.Context) (*Account, error) {
	if flags.Bool("vk.managed_mode") {
		return nil, errors.New("vk: managed mode is on, accounts are expected through the service socket instead of a local login")
	}

	const loginURL = "https://login.vk.ru/blank"

	log := slog.Default()
	log.Info("vk login: follow the instructions below")
	fmt.Println()
	fmt.Println("1. Make sure you are logged into the VK account you want to add.")
	fmt.Printf("2. Open DevTools (F12) and go to: %s\n", loginURL)
	fmt.Println("3. Go to the Storage/Application tab, open Cookies, and select login.vk.ru.")
	fmt.Println("4. Find the cookie named \"p\" and copy its Value.")
	fmt.Println("5. Paste it below and press Enter.")
	fmt.Println()

	if !flags.Bool("non_interactive") {
		openBrowser(loginURL)
	}

	fmt.Print("p cookie value: ")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("vk login: read cookie value: %w", err)
	}

	cookie, err := parsePastedCookie(line, "p")
	if err != nil {
		return nil, err
	}

	acct, err := AddAccountFromCookie(ctx, cookie)
	if err != nil {
		return nil, err
	}
	return &acct, nil
}

// parsePastedCookie accepts either a bare cookie value or, in case the user pasted a request's
// full Cookie header instead, picks the named cookie's value out of it
func parsePastedCookie(input, name string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", fmt.Errorf("vk login: pasted value is empty")
	}

	if rest, ok := strings.CutPrefix(input, name+"="); ok {
		input = rest
	} else if strings.Contains(input, ";") || strings.Contains(input, " ") {
		found := false
		for _, pair := range strings.Split(input, ";") {
			key, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok && key == name {
				input = strings.TrimSpace(value)
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("vk login: %q cookie not found in the pasted value", name)
		}
	}

	if input == "" {
		return "", fmt.Errorf("vk login: %q cookie is empty", name)
	}
	return input, nil
}

// openBrowser tries to open the URL in a browser appropriate for the current platform
func openBrowser(url string) {
	var cmds []struct {
		name string
		args []string
	}

	switch runtime.GOOS {
	case "windows":
		cmds = []struct {
			name string
			args []string
		}{{"cmd", []string{"/c", "start", url}}}
	case "darwin", "ios":
		cmds = []struct {
			name string
			args []string
		}{{"open", []string{url}}}
	case "android":
		cmds = []struct {
			name string
			args []string
		}{
			{"sh", []string{"-c", "termux-open-url " + url}},
			{"sh", []string{"-c", "/system/bin/am start -a android.intent.action.VIEW -d " + url}},
		}
	default:
		cmds = []struct {
			name string
			args []string
		}{
			{"xdg-open", []string{url}},
			{"gio", []string{"open", url}},
			{"sensible-browser", []string{url}},
		}
	}

	for _, c := range cmds {
		if err := exec.Command(c.name, c.args...).Start(); err == nil {
			return
		}
	}
}
