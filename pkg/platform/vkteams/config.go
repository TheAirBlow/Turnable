package vkteams

import (
	"fmt"

	"github.com/theairblow/turnable/pkg/config"
)

// VK Teams call modes
const (
	modeTURN = "turn" // Relay through the guest call's TURN servers
	modeSFU  = "sfu"  // Relay through the guest call's SFU
)

// Section represents the vkteams section of a platform entry
type Section struct {
	Type           string `json:"type,omitempty"`             // Call mode, turn or sfu
	Buffer         string `json:"buffer,omitempty"`           // sfu: join link of the buffer call the server listens in
	ClientsPerCall int    `json:"clients_per_call,omitempty"` // sfu, server: peers a call holds at once
	MaxCalls       int    `json:"max_calls,omitempty"`        // sfu, server: calls one client may be assigned
	Members        int    `json:"members,omitempty"`          // sfu, server: server participants waiting in every call
	Bandwidth      int    `json:"bandwidth,omitempty"`        // sfu: outbound rate of a call in KiB/s, unlimited when 0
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

	switch section.Type {
	case "", modeTURN, modeSFU:
	default:
		return fmt.Errorf("vkteams: invalid type %q (must be turn or sfu)", section.Type)
	}

	H.section = *section
	return nil
}

// NeedsGateway reports whether the configured mode relays through the Turnable server's gateway
func (H *Handler) NeedsGateway() bool {
	return H.section.Type != modeSFU
}
