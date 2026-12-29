package vk

import (
	"context"
	"errors"
	"fmt"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/okcalls"
	"github.com/theairblow/turnable/pkg/platform/sfu"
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
	Type           string `json:"type"`                       // Call mode, turn or sfu
	Buffer         string `json:"buffer,omitempty"`           // sfu: join link of the buffer call the server listens in
	ClientsPerCall int    `json:"clients_per_call,omitempty"` // sfu, server: peers a call holds at once
	MaxCalls       int    `json:"max_calls,omitempty"`        // sfu, server: calls one client may be assigned
	Members        int    `json:"members,omitempty"`          // sfu, server: server participants waiting in every call
	Bandwidth      int    `json:"bandwidth,omitempty"`        // sfu: outbound rate of a call in KiB/s, unlimited when 0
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

// Open authorizes with VK using the configured section and returns a session handing out peers
func (V *Handler) Open(ctx context.Context, req platform.OpenRequest) (platform.Session, error) {
	V.mu.RLock()
	section := V.section
	V.mu.RUnlock()

	if section.Type == modeSFU {
		return sfu.Open(ctx, V.backend(section), section.Buffer, req, V.logger())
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

	return turn.NewSession(infos, req.Gateway, req.Cloak, peer.Limits{Bandwidth: turnPeerBandwidth}, turnPeersPerServer, V.logger(), nil), nil
}

// Serve joins the buffer call and waits for clients, only the sfu mode listens
func (V *Handler) Serve(ctx context.Context) (platform.Listener, error) {
	V.mu.RLock()
	section := V.section
	V.mu.RUnlock()
	if section.Type != modeSFU {
		return nil, nil
	}
	return sfu.Serve(ctx, V.backend(section), sfu.ServerConfig{
		Buffer:         section.Buffer,
		ClientsPerCall: section.ClientsPerCall,
		MaxCalls:       section.MaxCalls,
		Members:        section.Members,
	}, V.logger())
}

// PeerMTU returns the payload of a peer relayed through VK
func (V *Handler) PeerMTU(linkMTU int) int {
	V.mu.RLock()
	defer V.mu.RUnlock()
	if V.section.Type == modeSFU {
		return sfu.PeerMTU(okcalls.MTU)
	}
	return turn.PeerMTU(linkMTU, false, true)
}
