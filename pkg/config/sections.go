package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
)

// Sections holds the namespaced component sections of an entry as raw JSON
type Sections map[string]json.RawMessage

// sectionDef describes a registered section type
type sectionDef struct {
	fields      map[string]bool // JSON field names of the section struct
	overridable map[string]bool // fields tagged override:"true"
}

var (
	sectionMu   sync.RWMutex               // guards sectionDefs
	sectionDefs = map[string]*sectionDef{} // registered sections by namespace
)

// RegisterSection registers the typed struct owned by a section namespace
func RegisterSection[T any](namespace string) {
	typ := reflect.TypeFor[T]()
	if typ.Kind() != reflect.Struct {
		panic(fmt.Sprintf("config: section %q must be a struct", namespace))
	}
	if namespace == "" || entryKeys[namespace] {
		panic(fmt.Sprintf("config: invalid section namespace %q", namespace))
	}

	def := &sectionDef{fields: map[string]bool{}, overridable: map[string]bool{}}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name := jsonName(f)
		if name == "" {
			continue
		}
		def.fields[name] = true
		if f.Tag.Get("override") == "true" {
			def.overridable[name] = true
		}
	}

	sectionMu.Lock()
	defer sectionMu.Unlock()
	if _, dup := sectionDefs[namespace]; dup {
		panic(fmt.Sprintf("config: duplicate section %q", namespace))
	}
	sectionDefs[namespace] = def
}

// SectionRegistered reports whether a section namespace is registered
func SectionRegistered(namespace string) bool {
	sectionMu.RLock()
	defer sectionMu.RUnlock()
	_, ok := sectionDefs[namespace]
	return ok
}

// GetSection decodes the section owned by a namespace, returning a zero value when it is absent
func GetSection[T any](s Sections, namespace string) (*T, error) {
	out := new(T)
	raw, ok := s[namespace]
	if !ok {
		return out, nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return nil, fmt.Errorf("section %q: %w", namespace, err)
	}

	return out, nil
}

// jsonName returns the JSON key of a struct field, or an empty string when it is not serialized
func jsonName(f reflect.StructField) string {
	if !f.IsExported() {
		return ""
	}

	tag := f.Tag.Get("json")
	if tag == "-" {
		return ""
	}

	name, _, _ := strings.Cut(tag, ",")
	if name == "" {
		return f.Name
	}

	return name
}

// entryKeys lists the keys of a platform entry that are not section namespaces
var entryKeys = map[string]bool{"platform": true, "public": true, "encryption": true, "name": true, "priority": true}

// splitKnown decodes data into known and returns the keys it has no field for
func splitKnown(data []byte, known any) (Sections, error) {
	if err := json.Unmarshal(data, known); err != nil {
		return nil, err
	}

	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, err
	}

	typ := reflect.TypeOf(known).Elem()
	for i := 0; i < typ.NumField(); i++ {
		delete(all, jsonName(typ.Field(i)))
	}

	if len(all) == 0 {
		return nil, nil
	}

	for k, raw := range all {
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			return nil, err
		}
		all[k] = buf.Bytes()
	}

	return all, nil
}

// joinSections serializes base and merges sections in as extra top-level keys
func joinSections(base any, sections Sections) ([]byte, error) {
	out, err := json.Marshal(base)
	if err != nil || len(sections) == 0 {
		return out, err
	}

	var merged map[string]json.RawMessage
	if err := json.Unmarshal(out, &merged); err != nil {
		return nil, err
	}
	for k, v := range sections {
		merged[k] = v
	}

	return json.Marshal(merged)
}

// ValidateEntryOverride checks that a per-user patch only touches overridable entry fields
func ValidateEntryOverride(patch json.RawMessage) error {
	var p map[string]json.RawMessage
	if err := json.Unmarshal(patch, &p); err != nil {
		return fmt.Errorf("override must be a JSON object: %w", err)
	}

	for _, key := range sortedKeys(p) {
		if key == "name" {
			continue
		}

		sectionMu.RLock()
		def, ok := sectionDefs[key]
		sectionMu.RUnlock()
		if !ok {
			return fmt.Errorf("%q cannot be overridden", key)
		}

		var fields map[string]json.RawMessage
		if err := json.Unmarshal(p[key], &fields); err != nil {
			return fmt.Errorf("override %q must be a JSON object: %w", key, err)
		}
		for _, field := range sortedKeys(fields) {
			if !def.fields[field] {
				return fmt.Errorf("unknown field %s.%s", key, field)
			}
			if !def.overridable[field] {
				return fmt.Errorf("%s.%s cannot be overridden", key, field)
			}
		}
	}

	return nil
}

// sortedKeys returns the keys of m in order
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// TurnSection configures how a connection uses the platform's TURN servers
type TurnSection struct {
	Peers int `json:"peers,omitempty" override:"true"` // Peer connections per session
}

// init registers the built-in sections
func init() {
	RegisterSection[TurnSection]("turn")
}
