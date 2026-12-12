// Package flags holds typed runtime switches set by default, environment or -f/--flag.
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

// String returns the kind's name, as shown by the flags command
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
	Description string // one line shown by the flags command

	Validate func(string) error // Rejects a value Set would otherwise accept, nil to accept any
	Apply    func(string)       // Called with the new value whenever it changes, nil for none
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
	mu      sync.RWMutex          // guards entries
	setMu   sync.Mutex            // serializes changes, so Apply sees values in the order they were stored
	entries = map[string]*entry{} // registered flags by key
)

// Register declares a flag, panicking on an empty or duplicate key
func Register(def Def) {
	mu.Lock()
	defer mu.Unlock()

	if def.Key == "" {
		panic("flags: key must not be empty")
	}
	if _, dup := entries[def.Key]; dup {
		panic(fmt.Sprintf("flags: duplicate flag %q", def.Key))
	}

	parsed, err := parse(def.Kind, def.Default)
	if err == nil && def.Validate != nil {
		err = def.Validate(parsed)
	}
	if err != nil {
		panic(fmt.Sprintf("flags: %q has an invalid default %q: %v", def.Key, def.Default, err))
	}

	entries[def.Key] = &entry{def: def, cur: def.Default}
	if def.Apply != nil {
		def.Apply(def.Default)
	}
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
	setMu.Lock()
	defer setMu.Unlock()

	mu.Lock()
	e, ok := entries[key]
	if !ok {
		mu.Unlock()
		return fmt.Errorf("unknown flag %q", key)
	}
	if e.locked {
		mu.Unlock()
		return fmt.Errorf("flag %q cannot be overridden", key)
	}

	parsed, err := e.parse(raw)
	if err != nil {
		mu.Unlock()
		return fmt.Errorf("flag %s: %w", key, err)
	}

	changed := e.cur != parsed
	e.cur = parsed
	mu.Unlock()

	if changed && e.def.Apply != nil {
		e.def.Apply(parsed)
	}
	return nil
}

// Force sets a flag and locks it against Set until Unlock
func Force(key, raw string) error {
	setMu.Lock()
	defer setMu.Unlock()

	mu.Lock()
	e, ok := entries[key]
	if !ok {
		mu.Unlock()
		return fmt.Errorf("unknown flag %q", key)
	}

	parsed, err := e.parse(raw)
	if err != nil {
		mu.Unlock()
		return fmt.Errorf("flag %s: %w", key, err)
	}

	changed := e.cur != parsed
	e.cur = parsed
	e.locked = true
	mu.Unlock()

	if changed && e.def.Apply != nil {
		e.def.Apply(parsed)
	}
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

// parse validates and normalizes raw for the entry's kind and checker
func (e *entry) parse(raw string) (string, error) {
	parsed, err := parse(e.def.Kind, raw)
	if err == nil && e.def.Validate != nil {
		err = e.def.Validate(parsed)
	}
	return parsed, err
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

// LoadEnv applies flags set in the environment, returning an error for each unparsable one
func LoadEnv() []error {
	setMu.Lock()
	defer setMu.Unlock()

	mu.Lock()
	var errs []error
	var applies []func()
	for key, e := range entries {
		raw, ok := os.LookupEnv(EnvName(key))
		if !ok {
			continue
		}

		parsed, err := e.parse(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("env %s: %w", EnvName(key), err))
			continue
		}

		if e.cur != parsed && e.def.Apply != nil {
			apply := e.def.Apply
			applies = append(applies, func() { apply(parsed) })
		}
		e.cur = parsed
	}
	mu.Unlock()

	for _, apply := range applies {
		apply()
	}

	return errs
}

// Assignment is one key=value pair out of a parsed -f/--flag value
type Assignment struct {
	Key   string
	Value string
}

// ParseAssignments splits a -f/--flag value into assignments, a bare key meaning true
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

// Flag is a snapshot of one registered flag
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
