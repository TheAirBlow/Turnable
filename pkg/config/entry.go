// Package config parses and validates client, server and service configs.
package config

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/theairblow/turnable/pkg/common"
)

// Connection types
const (
	TypeRelay  = "relay"  // Relay mode, tunnels through the platform's TURN servers to a Turnable server
	TypeDirect = "direct" // Direct mode, relays to an arbitrary UDP gateway with no authorization

	DirectUserUUID = "INSECURE-DIRECT-RELAY" // User UUID required by direct mode
)

// PlatformConfigurer is implemented by platform handlers that read their own section of an entry
type PlatformConfigurer interface {
	Namespace() string                 // Returns the section namespace owned by the platform
	Configure(sections Sections) error // Decodes and validates the platform's section
	NeedsGateway() bool                // Whether the platform needs the server to advertise a gateway
}

// PlatformEntry represents one way of reaching a server: a platform plus its own options
type PlatformEntry struct {
	Platform      string   `json:"platform"`                 // Platform's unique ID
	Public        bool     `json:"public,omitempty"`         // Available to every user without being listed, servers only
	SignalingOnly bool     `json:"signaling_only,omitempty"` // Only relays other platforms' handshakes, never carries data
	Name          string   `json:"name,omitempty"`           // Display name
	Priority      int      `json:"priority,omitempty"`       // Preference among entries the client may auto-pick, higher wins, ties broken randomly
	Sections      Sections `json:"-"`                        // Component sections by namespace
}

// UnmarshalJSON decodes the known fields and keeps every other key as a raw section
func (e *PlatformEntry) UnmarshalJSON(data []byte) error {
	type plain PlatformEntry
	var p plain
	sections, err := splitKnown(data, &p)
	if err != nil {
		return err
	}

	*e = PlatformEntry(p)
	e.Sections = sections
	return nil
}

// MarshalJSON encodes the known fields with the sections merged in
func (e PlatformEntry) MarshalJSON() ([]byte, error) {
	type plain PlatformEntry
	return joinSections(plain(e), e.Sections)
}

// Peers returns the peer connections per session requested by the turn section, at least 1
func (e PlatformEntry) Peers() int {
	turn, err := GetSection[TurnSection](e.Sections, "turn")
	if err != nil || turn.Peers < 1 {
		return 1
	}

	return turn.Peers
}

// WithOverride returns a copy of the entry with a per-user merge patch applied
func (e PlatformEntry) WithOverride(patch json.RawMessage) (PlatformEntry, error) {
	if len(patch) == 0 {
		return e, nil
	}

	base, err := json.Marshal(e)
	if err != nil {
		return e, err
	}

	merged, err := common.MergePatch(base, patch)
	if err != nil {
		return e, err
	}

	var out PlatformEntry
	if err := json.Unmarshal(merged, &out); err != nil {
		return e, err
	}

	return out, nil
}

// configurer instantiates the entry's platform handler and applies the entry's sections to it
func (e PlatformEntry) configurer() (PlatformConfigurer, error) {
	handler, err := common.PlatformsHolder.GetAny(e.Platform)
	if err != nil {
		return nil, fmt.Errorf("invalid platform id: %s", e.Platform)
	}

	configurer, ok := handler.(PlatformConfigurer)
	if !ok {
		return nil, nil
	}

	if err := configurer.Configure(e.Sections); err != nil {
		return nil, err
	}

	return configurer, nil
}

// NeedsGateway reports whether the entry's platform needs the server to advertise a gateway
func (e PlatformEntry) NeedsGateway() (bool, error) {
	configurer, err := e.configurer()
	if err != nil || configurer == nil {
		return false, err
	}

	return configurer.NeedsGateway(), nil
}

// Validate validates the entry
func (e PlatformEntry) Validate() error {
	configurer, err := e.configurer()
	if err != nil {
		return err
	}

	allowed := map[string]bool{"turn": true}
	if configurer != nil {
		allowed[configurer.Namespace()] = true
	}

	for _, ns := range sortedKeys(e.Sections) {
		if !allowed[ns] {
			return fmt.Errorf("unknown section %q for platform %s", ns, e.Platform)
		}
	}

	turn, err := GetSection[TurnSection](e.Sections, "turn")
	if err != nil {
		return err
	}
	if turn.Peers < 0 {
		return fmt.Errorf("invalid peers count: %d", turn.Peers)
	}

	return nil
}

// ValidatePubKey checks that s is a base64 ML-KEM-768 encapsulation key
func ValidatePubKey(s string) error {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	if _, err := mlkem.NewEncapsulationKey768(b); err != nil {
		return fmt.Errorf("invalid PQC public key structure: %w", err)
	}

	return nil
}

// ValidatePrivKey checks that s is a base64 ML-KEM-768 decapsulation key
func ValidatePrivKey(s string) error {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("invalid private key: %w", err)
	}

	if _, err := mlkem.NewDecapsulationKey768(b); err != nil {
		return fmt.Errorf("invalid PQC private key structure: %w", err)
	}

	return nil
}

// ValidateRetries checks that n is -1 or a non-negative retry count
func ValidateRetries(n int) error {
	if n < -1 {
		return fmt.Errorf("invalid fallback.retries: %d (must be -1 or greater)", n)
	}

	return nil
}

// validateHostPort checks that addr is host:port with both parts present
func validateHostPort(name, addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s: %s (expected host:port)", name, addr)
	}

	if common.IsNullOrWhiteSpace(host) || common.IsNullOrWhiteSpace(port) {
		return fmt.Errorf("invalid %s: %s (host or port is missing)", name, addr)
	}

	if strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("invalid %s: %s (invalid host)", name, addr)
	}

	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("invalid %s: %s (bad port)", name, addr)
	}

	return nil
}

// validateEntries validates every entry and requires at least one that can carry data
func validateEntries(m PlatformMap) error {
	data := false
	for _, id := range m.IDs() {
		if common.IsNullOrWhiteSpace(id) {
			return errors.New("platform entry id must not be empty")
		}
		entry, _ := m.Get(id)
		if err := entry.Validate(); err != nil {
			return fmt.Errorf("platform %s: %w", id, err)
		}
		data = data || !entry.SignalingOnly
	}
	if !data {
		return errors.New("at least one platform must not be signaling_only")
	}
	return nil
}
