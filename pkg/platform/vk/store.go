package vk

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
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

// MarkAccountBad flags an account as unusable until it is refreshed or logged in again
func MarkAccountBad(id, reason string) error {
	accountStore.Lock()
	defer accountStore.Unlock()

	file, path, err := loadAccountFile()
	if err != nil {
		return err
	}
	for i := range file.Accounts {
		if file.Accounts[i].ID == id {
			file.Accounts[i].Bad = reason
			return saveAccountFile(path, file)
		}
	}
	return nil
}

// UpsertAccount adds the account or replaces the one with the same ID
func UpsertAccount(acct Account) error {
	accountStore.Lock()
	defer accountStore.Unlock()

	file, path, err := loadAccountFile()
	if err != nil {
		return err
	}

	replaced := false
	for i, existing := range file.Accounts {
		if existing.ID == acct.ID {
			file.Accounts[i] = acct
			replaced = true
			break
		}
	}
	if !replaced {
		file.Accounts = append(file.Accounts, acct)
	}

	return saveAccountFile(path, file)
}

// DeleteAccount removes an account by ID, reporting whether one was removed
func DeleteAccount(id string) (bool, error) {
	accountStore.Lock()
	defer accountStore.Unlock()

	file, path, err := loadAccountFile()
	if err != nil {
		return false, err
	}

	out := file.Accounts[:0]
	removed := false
	for _, acct := range file.Accounts {
		if acct.ID == id {
			removed = true
			continue
		}
		out = append(out, acct)
	}
	if !removed {
		return false, nil
	}

	file.Accounts = out
	return true, saveAccountFile(path, file)
}
