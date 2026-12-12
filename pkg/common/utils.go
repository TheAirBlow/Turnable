package common

import (
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/theairblow/turnable/pkg/flags"
)

// init registers the data directory flag
func init() {
	flags.Register(flags.Def{
		Key:         "data_path",
		Kind:        flags.KindString,
		Default:     "",
		Description: "directory for DNS cache, service state and VK accounts, auto-picked to a writable one when unset",
	})
}

// IsNullOrWhiteSpace checks whether a string is empty with whitespaces removed
func IsNullOrWhiteSpace(s string) bool {
	return len(strings.TrimSpace(s)) == 0
}

// DataDir returns the directory for persisted data, or empty when none is set
func DataDir() string {
	return strings.TrimSpace(flags.String("data_path"))
}

// InitDataDir sets data_path to a writable directory unless one was already given
func InitDataDir() {
	if dir := DataDir(); dir != "" {
		if !writableDir(dir) {
			slog.Warn("data_path is not writable, features that depend on persistence will not work", "path", dir)
		}
		return
	}

	for _, dir := range dataDirCandidates() {
		if !writableDir(dir) {
			continue
		}

		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
		if err := flags.Set("data_path", dir); err == nil {
			return
		}
	}

	slog.Warn("no writable data directory found, features that depend on persistence (DNS cache, service persistence, VK accounts) will not work, set data_path to override")
}

// dataDirCandidates lists data directories in order of preference
func dataDirCandidates() []string {
	var dirs []string
	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		if info, err := os.Stat(configDir); err == nil && info.IsDir() {
			dirs = append(dirs, filepath.Join(configDir, "turnable"))
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, ".turnable"))
	}

	return append(dirs, ".turnable")
}

// writableDir creates dir if needed and reports whether a file can be written in it
func writableDir(dir string) bool {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}

	f, err := os.CreateTemp(dir, ".write_test_*")
	if err != nil {
		return false
	}

	name := f.Name()
	_ = f.Close()
	return os.Remove(name) == nil
}

// WriteFileAtomic replaces a file so readers never see a partial write
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), path)
}

// NestedString walks nested maps and returns terminal scalar as string
func NestedString(value map[string]any, keys ...string) (string, bool) {
	var current any = value
	for _, key := range keys {
		next, ok := current.(map[string]any)
		if !ok {
			return "", false
		}
		current = next[key]
	}

	switch typed := current.(type) {
	case string:
		return typed, true
	case float64:
		return strconv.FormatInt(int64(typed), 10), true
	default:
		return "", false
	}
}

// FirstNonEmpty returns first non-empty trimmed string from input list
func FirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// StringifyAny converts supported scalar JSON value into string form
func StringifyAny(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case float64:
		return strconv.FormatInt(int64(typed), 10)
	default:
		return ""
	}
}

// StringSliceAny normalizes a JSON value into a string slice
func StringSliceAny(raw any) []string {
	switch value := raw.(type) {
	case []string:
		return append([]string(nil), value...)
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			text := strings.TrimSpace(StringifyAny(item))
			if text != "" {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}
