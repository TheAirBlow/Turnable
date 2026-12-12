package vkteams

import (
	"fmt"

	"github.com/theairblow/turnable/pkg/config"
)

// VK Teams call modes
const (
	modeTURN = "turn" // Relay through the guest call's TURN servers
)

// Section represents the vkteams section of a platform entry
type Section struct {
	Type string `json:"type,omitempty"` // Call mode, only turn is supported
}

// init registers the vkteams section
func init() {
	config.RegisterSection[Section]("vkteams")
}

// Namespace returns the section namespace owned by VK Teams
func (H *Handler) Namespace() string {
	return "vkteams"
}

// Configure decodes and validates the vkteams section
func (H *Handler) Configure(sections config.Sections) error {
	section, err := config.GetSection[Section](sections, "vkteams")
	if err != nil {
		return err
	}

	if section.Type != "" && section.Type != modeTURN {
		return fmt.Errorf("vkteams: invalid type %q (must be turn)", section.Type)
	}
	return nil
}

// NeedsGateway reports that peers always relay through the Turnable server's gateway
func (H *Handler) NeedsGateway() bool {
	return true
}
