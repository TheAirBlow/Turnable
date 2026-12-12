package vk

import (
	"errors"
	"fmt"
	"strings"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
)

// VK call modes
const (
	modeTURN = "turn" // Relay through the call's TURN servers
	modeSFU  = "sfu"  // Relay through the call's SFU
)

// Section represents the vk section of a platform entry
type Section struct {
	Type     string `json:"type"`                               // Call mode, turn or sfu
	CallID   string `json:"call_id"`                            // Call's ID on the platform
	Username string `json:"username,omitempty" override:"true"` // Display name in the call, random when empty
}

func init() {
	config.RegisterSection[Section]("vk")
}

// Namespace returns the section namespace owned by VK
func (V *Handler) Namespace() string {
	return "vk"
}

// Configure decodes and validates the vk section
func (V *Handler) Configure(sections config.Sections) error {
	section, err := config.GetSection[Section](sections, "vk")
	if err != nil {
		return err
	}

	switch section.Type {
	case modeTURN, modeSFU:
	default:
		return fmt.Errorf("vk: invalid type %q (must be turn or sfu)", section.Type)
	}

	if common.IsNullOrWhiteSpace(section.CallID) {
		return errors.New("vk: call_id is required")
	}

	V.mu.Lock()
	V.section = *section
	V.mu.Unlock()
	return nil
}

// NeedsGateway reports whether the configured mode relays through the Turnable server's gateway
func (V *Handler) NeedsGateway() bool {
	V.mu.RLock()
	defer V.mu.RUnlock()
	return V.section.Type == modeTURN
}

// Authorize authorizes with VK using the configured section
func (V *Handler) Authorize() error {
	V.mu.RLock()
	section := V.section
	V.mu.RUnlock()

	if section.Type == modeSFU {
		return errors.New("vk: sfu mode is not implemented yet")
	}

	username := strings.TrimSpace(section.Username)
	if username == "" {
		username = common.GenerateUsername()
	}

	return V.authorizeCall(section.CallID, username)
}
