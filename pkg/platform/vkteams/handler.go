// Package vkteams connects through guest calls of VK Teams, no account needed.
package vkteams

import (
	"context"
	"errors"
	"log/slog"

	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/okcalls"
	"github.com/theairblow/turnable/pkg/platform/sfu"
	"github.com/theairblow/turnable/pkg/platform/turn"
)

// Limits of VK Teams' TURN servers
const (
	turnPeersPerServer = 10         // allocations one IP may hold on a single TURN server
	turnPeerBandwidth  = 200 * 1024 // outbound rate allowed for each allocation, in bytes/sec
)

// Handler authorizes as a VK Teams guest and hands out TURN peers
type Handler struct {
	log     *slog.Logger // logger, the default one when unset
	section Section      // configured vkteams section
}

// ID returns the unique ID of this handler
func (H *Handler) ID() string {
	return "vkteams"
}

// SetLogger changes the slog logger instance
func (H *Handler) SetLogger(log *slog.Logger) {
	H.log = log
}

// logger returns the configured logger or the default one
func (H *Handler) logger() *slog.Logger {
	if H.log == nil {
		return slog.Default()
	}
	return H.log
}

// Open creates a guest call and returns a session handing out peers
func (H *Handler) Open(ctx context.Context, req platform.OpenRequest) (platform.Session, error) {
	if H.section.Type == modeSFU {
		return sfu.Open(ctx, H.backend(), H.section.Buffer, req, H.logger())
	}
	if req.Gateway == "" {
		return nil, errors.New("vkteams: turn mode needs the server's gateway")
	}

	infos, err := H.guestCall(ctx)
	if err != nil {
		return nil, err
	}

	return turn.NewSession(infos, req.Gateway, req.Cloak, peer.Limits{Bandwidth: turnPeerBandwidth}, turnPeersPerServer, H.logger(), nil), nil
}

// Serve joins the buffer call and waits for clients, only the sfu mode listens
func (H *Handler) Serve(ctx context.Context) (platform.Listener, error) {
	if H.section.Type != modeSFU {
		return nil, nil
	}
	return sfu.Serve(ctx, H.backend(), sfu.ServerConfig{
		Buffer:         H.section.Buffer,
		ClientsPerCall: H.section.ClientsPerCall,
		MaxCalls:       H.section.MaxCalls,
		Members:        H.section.Members,
	}, H.logger())
}

// PeerMTU returns the payload of a peer relayed through VK Teams
func (H *Handler) PeerMTU(linkMTU int) int {
	if H.section.Type == modeSFU {
		return sfu.PeerMTU(okcalls.MTU)
	}
	return turn.PeerMTU(linkMTU, false, true)
}
