package cloak

import (
	"context"

	"github.com/theairblow/turnable/pkg/peer"
)

// NoneHandler represents a passthrough cloak
type NoneHandler struct{}

// ID returns the unique ID of this handler
func (N *NoneHandler) ID() string {
	return "none"
}

// Overhead returns zero, packets are left untouched
func (N *NoneHandler) Overhead() int {
	return 0
}

// Wrap returns the peer as-is
func (N *NoneHandler) Wrap(_ context.Context, _ Side, p peer.Peer) (peer.Peer, error) {
	return p, nil
}
