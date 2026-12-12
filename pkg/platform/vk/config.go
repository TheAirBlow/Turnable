package vk

import (
	"context"
	"errors"
	"fmt"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/turn"
)

// Limits of VK's TURN servers
const (
	turnPeersPerServer = 10         // allocations one IP may hold on a single TURN server
	turnPeerBandwidth  = 200 * 1024 // outbound rate VK allows each allocation, in bytes/sec
)

// VK call modes
const (
	modeTURN = "turn" // Relay through the call's TURN servers
	modeSFU  = "sfu"  // Relay through the call's SFU
)

// Section represents the vk section of a platform entry
type Section struct {
	Type string `json:"type"` // Call mode, turn or sfu
}

// init registers the vk section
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

// Open authorizes with VK using the configured section and returns a session handing out TURN peers
func (V *Handler) Open(ctx context.Context, req platform.OpenRequest) (platform.Session, error) {
	V.mu.RLock()
	section := V.section
	V.mu.RUnlock()

	if section.Type == modeSFU {
		return nil, errors.New("vk: sfu mode is not implemented yet")
	}
	if req.Gateway == "" {
		return nil, errors.New("vk: turn mode needs the server's gateway")
	}
	if err := V.authorize(ctx); err != nil {
		return nil, err
	}

	V.mu.RLock()
	infos := append([]turn.Info(nil), V.turnInfos...)
	V.mu.RUnlock()
	if len(infos) == 0 {
		return nil, errors.New("vk: call returned no turn servers")
	}

	return turn.NewSession(infos, req.Gateway, req.Cloak, peer.Limits{Bandwidth: turnPeerBandwidth}, turnPeersPerServer, V.logger(), V.Close), nil
}

// PeerMTU returns the payload of a peer relayed through VK's TURN servers
func (V *Handler) PeerMTU(linkMTU int) int {
	return turn.PeerMTU(linkMTU, false, true)
}
