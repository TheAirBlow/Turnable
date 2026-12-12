// Package flags holds a process-wide, strongly typed set of runtime switches. Components
// register the flags they read with Register, in an init() alongside the code that consumes
// them, mirroring how pkg/config registers its sections. Values come from three places, lowest
// priority first: the registered default, the flag's environment variable (LoadEnv), and an
// explicit Set (the CLI's -f/--flag, or a service's live flag edit).
package flags

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Kind is the strong type a flag's value is parsed and rendered as
type Kind int

const (
	KindBool   Kind = iota // "1"/"0"/"true"/"false", bare key with no "=" means true
	KindInt                // base-10 signed integer
	KindString             // raw string, taken verbatim
)

// String returns the kind's name, as used by `-f list`
func (k Kind) String() string {
	switch k {
	case KindBool:
		return "bool"
	case KindInt:
		return "int"
	case KindString:
		return "string"
	default:
		return "unknown"
	}
}

// Def declares one flag a component reads
type Def struct {
	Key         string // dotted key, e.g. "non_interactive" or "vk.manual_captcha"
	Kind        Kind   // the value's strong type
	Default     string // default value in its string form
	Description string // one line shown by `-f list`
}

// EnvName returns the environment variable a flag's value may also come from
func EnvName(key string) string {
	return strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

// entry is a registered flag's definition plus its live value
type entry struct {
	def    Def
	cur    string
	locked bool // set by Force, refuses further Set calls until Unlock
}

var (
	mu      sync.RWMutex
	entries = map[string]*entry{}
)

// Register declares a flag and its default; panics on an empty or duplicate key
func Register(def Def) {
	mu.Lock()
	defer mu.Unlock()

	if def.Key == "" {
		panic("flags: key must not be empty")
	}
	if _, dup := entries[def.Key]; dup {
		panic(fmt.Sprintf("flags: duplicate flag %q", def.Key))
	}

	if _, err := parse(def.Kind, def.Default); err != nil {
		panic(fmt.Sprintf("flags: %q has an invalid default %q: %v", def.Key, def.Default, err))
	}

	entries[def.Key] = &entry{def: def, cur: def.Default}
}

// Exists reports whether key is a registered flag
func Exists(key string) bool {
	mu.RLock()
	defer mu.RUnlock()
	_, ok := entries[key]
	return ok
}

// Bool returns a bool flag's current value, false if it is not registered
func Bool(key string) bool {
	b, _ := strconv.ParseBool(get(key))
	return b
}

// Int returns an int flag's current value, 0 if it is not registered
func Int(key string) int {
	n, _ := strconv.Atoi(get(key))
	return n
}

// String returns a string flag's current value, "" if it is not registered
func String(key string) string {
	return get(key)
}

// get returns a flag's current raw value
func get(key string) string {
	mu.RLock()
	defer mu.RUnlock()
	e, ok := entries[key]
	if !ok {
		return ""
	}
	return e.cur
}

// Set parses raw as key's registered type and stores it, refusing a key Force locked
func Set(key, raw string) error {
	mu.Lock()
	defer mu.Unlock()

	e, ok := entries[key]
	if !ok {
		return fmt.Errorf("unknown flag %q", key)
	}
	if e.locked {
		return fmt.Errorf("flag %q cannot be overridden", key)
	}

	parsed, err := parse(e.def.Kind, raw)
	if err != nil {
		return fmt.Errorf("flag %s: %w", key, err)
	}

	e.cur = parsed
	return nil
}

// Force sets a flag's value and locks it against further Set calls until Unlock, for a context
// (such as service mode) that must pin a flag for the life of the process
func Force(key, raw string) error {
	mu.Lock()
	defer mu.Unlock()

	e, ok := entries[key]
	if !ok {
		return fmt.Errorf("unknown flag %q", key)
	}

	parsed, err := parse(e.def.Kind, raw)
	if err != nil {
		return fmt.Errorf("flag %s: %w", key, err)
	}

	e.cur = parsed
	e.locked = true
	return nil
}

// Unlock releases a flag Force locked, letting Set change it again
func Unlock(key string) {
	mu.Lock()
	defer mu.Unlock()
	if e, ok := entries[key]; ok {
		e.locked = false
	}
}

// Locked reports whether key is currently locked against Set
func Locked(key string) bool {
	mu.RLock()
	defer mu.RUnlock()
	e, ok := entries[key]
	return ok && e.locked
}

// parse validates and normalizes raw for kind
func parse(kind Kind, raw string) (string, error) {
	switch kind {
	case KindBool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return "", fmt.Errorf("invalid bool %q (use 1, 0, true or false)", raw)
		}
		return strconv.FormatBool(b), nil
	case KindInt:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return "", fmt.Errorf("invalid int %q", raw)
		}
		return strconv.Itoa(n), nil
	default:
		return raw, nil
	}
}

// LoadEnv applies every registered flag's environment variable over its current value, skipping
// unset variables; it returns one error per variable that fails to parse, having skipped it
func LoadEnv() []error {
	mu.Lock()
	defer mu.Unlock()

	var errs []error
	for key, e := range entries {
		raw, ok := os.LookupEnv(EnvName(key))
		if !ok {
			continue
		}

		parsed, err := parse(e.def.Kind, raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: %w", EnvName(key), err))
			continue
		}

		e.cur = parsed
	}

	return errs
}

// Assignment is one key=value pair out of a parsed -f/--flag value
type Assignment struct {
	Key   string
	Value string
}

// ParseAssignments splits a comma-separated -f/--flag value into assignments; a bare key with no
// "=" is treated as "=1" (true)
func ParseAssignments(raw string) []Assignment {
	var out []Assignment
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		key, val, ok := strings.Cut(part, "=")
		if !ok {
			val = "1"
		}

		out = append(out, Assignment{Key: strings.TrimSpace(key), Value: strings.TrimSpace(val)})
	}

	return out
}

// Flag is a point-in-time snapshot of one registered flag, as listed by `-f list`
type Flag struct {
	Key         string
	Kind        Kind
	Value       string
	Default     string
	Locked      bool
	Description string
}

// List returns every registered flag, sorted by key
func List() []Flag {
	mu.RLock()
	defer mu.RUnlock()

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]Flag, 0, len(keys))
	for _, k := range keys {
		e := entries[k]
		out = append(out, Flag{Key: k, Kind: e.def.Kind, Value: e.cur, Default: e.def.Default, Locked: e.locked, Description: e.def.Description})
	}

	return out
}
