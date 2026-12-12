package vk

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/theairblow/turnable/pkg/common"
)

// backgroundRefreshInterval is how often the background job checks every account for staleness
const backgroundRefreshInterval = time.Hour

// AddAccountFromCookie validates a VK "p" cookie, resolves its identity, and stores it as an account
func AddAccountFromCookie(ctx context.Context, cookie string) (Account, error) {
	if common.IsNullOrWhiteSpace(cookie) {
		return Account{}, errors.New("vk: cookie is empty")
	}

	h := &Handler{}
	h.ensureInit()

	acct := Account{Cookie: strings.TrimSpace(cookie), AddedAt: time.Now().Unix()}
	if err := h.refreshAccount(ctx, &acct); err != nil {
		return Account{}, fmt.Errorf("vk: cookie rejected: %w", err)
	}

	accessToken, userID, err := h.webToken(ctx, acct)
	if err != nil {
		return Account{}, err
	}
	if userID == "" {
		return Account{}, errors.New("vk: could not resolve the account's user ID")
	}

	acct.ID = userID
	acct.Name, err = h.fetchAccountName(ctx, accessToken)
	if err != nil {
		h.logger().Warn("vk could not resolve account display name", "account", acct.ID, "error", err)
	}

	if err := UpsertAccount(acct); err != nil {
		return Account{}, err
	}
	return acct, nil
}

// fetchAccountName resolves an account's display name from its access token
func (V *Handler) fetchAccountName(ctx context.Context, accessToken string) (string, error) {
	resp, err := V.postVKForm(ctx, vkAPIEndpoint+"/account.getProfileInfo?v="+vkAPIVersion+"&client_id="+vkClientID, common.NewValues(
		"access_token", accessToken,
	), nil)
	if err != nil {
		return "", err
	}
	if err := checkVKCallsError(resp); err != nil {
		return "", err
	}

	first, _ := common.NestedString(resp, "response", "first_name")
	last, _ := common.NestedString(resp, "response", "last_name")
	name := strings.TrimSpace(first + " " + last)
	if name == "" {
		return "", errors.New("profile has no name")
	}
	return name, nil
}

// RefreshResult reports the outcome of refreshing one account
type RefreshResult struct {
	Account Account // account as it stood before the refresh
	Error   error   // non-nil if the refresh failed
}

// RefreshAll refreshes the cookie chain of the stored accounts regardless of staleness, only the listed ones when ids is not empty
func RefreshAll(ctx context.Context, ids ...string) ([]RefreshResult, error) {
	accounts, err := ListAccounts()
	if err != nil {
		return nil, err
	}

	if len(ids) > 0 {
		accounts = slices.DeleteFunc(accounts, func(a Account) bool { return !slices.Contains(ids, a.ID) })
	}

	h := &Handler{}
	h.ensureInit()

	results := make([]RefreshResult, 0, len(accounts))
	for _, acct := range accounts {
		original := acct
		err := h.refreshAccount(ctx, &acct)
		if errors.Is(err, errDeadAccount) {
			acct.Bad = err.Error()
			_ = UpsertAccount(acct)
		} else if err == nil {
			err = UpsertAccount(acct)
		}
		results = append(results, RefreshResult{Account: original, Error: err})
	}
	return results, nil
}

// refreshAllStale refreshes only the accounts whose cookie chain has gone stale
func refreshAllStale(ctx context.Context) {
	accounts, err := ListAccounts()
	if err != nil {
		if !errors.Is(err, errNoDataDir) {
			slog.Default().Warn("vk background refresh could not list accounts", "error", err)
		}
		return
	}

	h := &Handler{}
	h.ensureInit()

	for _, acct := range accounts {
		if acct.Bad != "" || !acct.Stale(cookieRefreshInterval) {
			continue
		}

		if err := h.refreshAccount(ctx, &acct); err != nil {
			slog.Default().Warn("vk background refresh failed", "account", acct.ID, "error", err)
			if errors.Is(err, errDeadAccount) {
				acct.Bad = err.Error()
				_ = UpsertAccount(acct)
			}
			continue
		}
		if err := UpsertAccount(acct); err != nil {
			slog.Default().Warn("vk background refresh could not save account", "account", acct.ID, "error", err)
			continue
		}
		slog.Default().Info("vk account refreshed in the background", "account", acct.ID, "name", acct.Name)
	}
}

// backgroundRefreshOnce guards StartBackgroundRefresh so it runs at most once per process
var backgroundRefreshOnce sync.Once

// StartBackgroundRefresh keeps every stored VK account's cookies alive for the life of the process.
// It is meant for long-running commands (server, client, service) and is a no-op if called twice.
func StartBackgroundRefresh() {
	backgroundRefreshOnce.Do(func() {
		go func() {
			refreshAllStale(context.Background())

			ticker := time.NewTicker(backgroundRefreshInterval)
			defer ticker.Stop()
			for range ticker.C {
				refreshAllStale(context.Background())
			}
		}()
	})
}
