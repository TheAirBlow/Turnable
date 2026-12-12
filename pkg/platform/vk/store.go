package vk

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/common"
)

// accountFileMode is the permission of vk.json, it holds live session cookies
const accountFileMode = 0o600

// errNoDataDir is returned by the account store when no data directory is available
var errNoDataDir = errors.New("vk: no data directory available, set data_path")

// Account is a VK account logged into Turnable through its persistent session cookie
type Account struct {
	ID          string `json:"id"`                     // VK numeric user ID
	Name        string `json:"name"`                   // display name, refreshed on login and refresh
	Cookie      string `json:"cookie"`                 // the "p" session cookie from login.vk.ru
	RemixSID    string `json:"remixsid,omitempty"`     // cached remixsid cookie, renewed by refresh
	LastRefresh int64  `json:"last_refresh,omitempty"` // unix seconds the cookie chain was last renewed
	AddedAt     int64  `json:"added_at"`               // unix seconds the account was logged in
	Bad         string `json:"bad,omitempty"`          // why the account was marked unusable, empty while it is good
}

// Stale reports whether the account's cookie chain needs a refresh before use
func (a Account) Stale(maxAge time.Duration) bool {
	return a.RemixSID == "" || time.Since(time.Unix(a.LastRefresh, 0)) > maxAge
}

// accountFile is the on-disk representation of vk.json
type accountFile struct {
	Accounts []Account `json:"accounts"`
}

// accountStore guards reads and writes of vk.json
var accountStore sync.Mutex

// accountStorePath returns the vk.json path inside the data directory
func accountStorePath() (string, error) {
	dir := common.DataDir()
	if dir == "" {
		return "", errNoDataDir
	}
	return filepath.Join(dir, "vk.json"), nil
}

// loadAccountFile reads vk.json, an empty file is not an error
func loadAccountFile() (accountFile, string, error) {
	path, err := accountStorePath()
	if err != nil {
		return accountFile{}, "", err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return accountFile{}, path, nil
		}
		return accountFile{}, path, err
	}

	var file accountFile
	if err := json.Unmarshal(data, &file); err != nil {
		return accountFile{}, path, fmt.Errorf("vk: parse %s: %w", path, err)
	}
	return file, path, nil
}

// saveAccountFile writes vk.json atomically
func saveAccountFile(path string, file accountFile) error {
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return common.WriteFileAtomic(path, data, accountFileMode)
}

// ListAccounts returns every logged in VK account
func ListAccounts() ([]Account, error) {
	accountStore.Lock()
	defer accountStore.Unlock()

	file, _, err := loadAccountFile()
	if err != nil {
		return nil, err
	}
	return file.Accounts, nil
}

// AccountEventKind says what happened to the stored accounts
type AccountEventKind int

const (
	AccountAdded     AccountEventKind = iota + 1 // A new account was logged in
	AccountMarkedBad                             // An account became unusable
	AccountRestored                              // A bad account was refreshed or logged in again
	AccountDeleted                               // An account was removed
	AccountReordered                             // The order accounts are tried in changed
)

// AccountEvent describes one change to the stored accounts
type AccountEvent struct {
	Kind    AccountEventKind // What happened
	Account Account          // The account concerned, zero for AccountReordered
}

var accountObserver atomic.Pointer[func(AccountEvent)] // receives every AccountEvent

// SetAccountObserver sets the function called after each change to the stored accounts, nil removes it
func SetAccountObserver(fn func(AccountEvent)) {
	if fn == nil {
		accountObserver.Store(nil)
		return
	}
	accountObserver.Store(&fn)
}

// notifyAccount passes an event to the observer
func notifyAccount(ev *AccountEvent) {
	if fn := accountObserver.Load(); fn != nil && ev != nil {
		(*fn)(*ev)
	}
}

// MarkAccountBad flags an account as unusable until it is refreshed or logged in again
func MarkAccountBad(id, reason string) error {
	var ev *AccountEvent
	defer func() { notifyAccount(ev) }()

	accountStore.Lock()
	defer accountStore.Unlock()

	file, path, err := loadAccountFile()
	if err != nil {
		return err
	}
	for i := range file.Accounts {
		if file.Accounts[i].ID == id {
			if file.Accounts[i].Bad != reason {
				ev = &AccountEvent{Kind: AccountMarkedBad}
			}
			file.Accounts[i].Bad = reason
			if err := saveAccountFile(path, file); err != nil {
				ev = nil
				return err
			}
			if ev != nil {
				ev.Account = file.Accounts[i]
			}
			return nil
		}
	}
	return nil
}

// UpsertAccount adds the account or replaces the one with the same ID, keeping its position
func UpsertAccount(acct Account) error {
	var ev *AccountEvent
	defer func() { notifyAccount(ev) }()

	accountStore.Lock()
	defer accountStore.Unlock()

	file, path, err := loadAccountFile()
	if err != nil {
		return err
	}

	replaced := false
	for i, existing := range file.Accounts {
		if existing.ID != acct.ID {
			continue
		}

		switch {
		case existing.Bad == "" && acct.Bad != "":
			ev = &AccountEvent{Kind: AccountMarkedBad, Account: acct}
		case existing.Bad != "" && acct.Bad == "":
			ev = &AccountEvent{Kind: AccountRestored, Account: acct}
		}
		file.Accounts[i] = acct
		replaced = true
		break
	}
	if !replaced {
		file.Accounts = append(file.Accounts, acct)
		ev = &AccountEvent{Kind: AccountAdded, Account: acct}
	}

	if err := saveAccountFile(path, file); err != nil {
		ev = nil
		return err
	}
	return nil
}

// DeleteAccount removes an account by ID, reporting whether one was removed
func DeleteAccount(id string) (bool, error) {
	var ev *AccountEvent
	defer func() { notifyAccount(ev) }()

	accountStore.Lock()
	defer accountStore.Unlock()

	file, path, err := loadAccountFile()
	if err != nil {
		return false, err
	}

	out := file.Accounts[:0]
	var removed *Account
	for _, acct := range file.Accounts {
		if acct.ID == id {
			removed = &acct
			continue
		}
		out = append(out, acct)
	}
	if removed == nil {
		return false, nil
	}

	file.Accounts = out
	if err := saveAccountFile(path, file); err != nil {
		return false, err
	}

	ev = &AccountEvent{Kind: AccountDeleted, Account: *removed}
	return true, nil
}

// ReorderAccounts moves the listed accounts to the front in the given order, the rest keep their order after them.
// Accounts are tried in this order when authorizing a call.
func ReorderAccounts(ids []string) error {
	var ev *AccountEvent
	defer func() { notifyAccount(ev) }()

	accountStore.Lock()
	defer accountStore.Unlock()

	file, path, err := loadAccountFile()
	if err != nil {
		return err
	}

	byID := make(map[string]Account, len(file.Accounts))
	for _, acct := range file.Accounts {
		byID[acct.ID] = acct
	}

	out := make([]Account, 0, len(file.Accounts))
	listed := make(map[string]bool, len(ids))
	for _, id := range ids {
		acct, ok := byID[id]
		if !ok {
			return fmt.Errorf("vk: account %q not found", id)
		}
		if listed[id] {
			return fmt.Errorf("vk: account %q is listed twice", id)
		}
		listed[id] = true
		out = append(out, acct)
	}
	for _, acct := range file.Accounts {
		if !listed[acct.ID] {
			out = append(out, acct)
		}
	}

	if slices.EqualFunc(out, file.Accounts, func(a, b Account) bool { return a.ID == b.ID }) {
		return nil
	}

	file.Accounts = out
	if err := saveAccountFile(path, file); err != nil {
		return err
	}

	ev = &AccountEvent{Kind: AccountReordered}
	return nil
}
