// Package vkteams connects through guest calls of VK Teams, no account needed.
package vkteams

import (
	"context"
	"errors"
	"log/slog"

	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/turn"
)

// Limits of VK Teams' TURN servers
const (
	turnPeersPerServer = 10         // allocations one IP may hold on a single TURN server
	turnPeerBandwidth  = 200 * 1024 // outbound rate allowed for each allocation, in bytes/sec
)

// Handler authorizes as a VK Teams guest and hands out TURN peers
type Handler struct {
	log *slog.Logger // logger, the default one when unset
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

// Open creates a guest call and returns a session handing out TURN peers
func (H *Handler) Open(ctx context.Context, req platform.OpenRequest) (platform.Session, error) {
	if req.Gateway == "" {
		return nil, errors.New("vkteams: turn mode needs the server's gateway")
	}

	infos, err := H.guestCall(ctx)
	if err != nil {
		return nil, err
	}

	return turn.NewSession(infos, req.Gateway, req.Cloak, peer.Limits{Bandwidth: turnPeerBandwidth}, turnPeersPerServer, H.logger(), nil), nil
}

// PeerMTU returns the payload of a peer relayed through VK Teams' TURN servers
func (H *Handler) PeerMTU(linkMTU int) int {
	return turn.PeerMTU(linkMTU, false, true)
}
