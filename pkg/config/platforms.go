package config

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// PlatformMap holds platform entries by ID, preserving the order they were declared in. That
// order is what AutoChoice falls back to when two entries tie on priority.
type PlatformMap struct {
	ids     []string
	entries map[string]PlatformEntry
}

// NewPlatformMap creates an empty PlatformMap
func NewPlatformMap() PlatformMap {
	return PlatformMap{entries: map[string]PlatformEntry{}}
}

// PlatformsFrom builds a PlatformMap from a plain map, ordered alphabetically by ID since a Go
// map carries no order of its own; prefer unmarshaling JSON when declaration order matters
func PlatformsFrom(m map[string]PlatformEntry) PlatformMap {
	pm := NewPlatformMap()
	for _, id := range sortedKeys(m) {
		pm.Set(id, m[id])
	}
	return pm
}

// Set adds or replaces the entry for id, appending new IDs to the end of the declaration order
func (m *PlatformMap) Set(id string, entry PlatformEntry) {
	if m.entries == nil {
		m.entries = map[string]PlatformEntry{}
	}
	if _, exists := m.entries[id]; !exists {
		m.ids = append(m.ids, id)
	}
	m.entries[id] = entry
}

// Get returns the entry for id and whether it exists
func (m PlatformMap) Get(id string) (PlatformEntry, bool) {
	e, ok := m.entries[id]
	return e, ok
}

// IDs returns the entry IDs in declaration order
func (m PlatformMap) IDs() []string {
	return append([]string(nil), m.ids...)
}

// Len returns the number of entries
func (m PlatformMap) Len() int {
	return len(m.ids)
}

// MarshalJSON writes the entries as a JSON object in declaration order
func (m PlatformMap) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, id := range m.ids {
		if i > 0 {
			buf.WriteByte(',')
		}

		key, err := json.Marshal(id)
		if err != nil {
			return nil, err
		}
		buf.Write(key)
		buf.WriteByte(':')

		val, err := json.Marshal(m.entries[id])
		if err != nil {
			return nil, err
		}
		buf.Write(val)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// UnmarshalJSON reads a JSON object, recording the order its keys appeared in
func (m *PlatformMap) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))

	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("platforms: expected a JSON object")
	}

	*m = NewPlatformMap()
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := keyTok.(string)

		var entry PlatformEntry
		if err := dec.Decode(&entry); err != nil {
			return fmt.Errorf("platform %s: %w", key, err)
		}

		if _, dup := m.entries[key]; dup {
			return fmt.Errorf("duplicate platform id %q", key)
		}
		m.Set(key, entry)
	}

	return nil
}
