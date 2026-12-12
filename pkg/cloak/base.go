// Package cloak disguises the packets of each peer connection.
package cloak

import (
	"context"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/peer"
)

// Side tells a cloak which end of the connection it wraps
type Side int

const (
	Client Side = iota // The end that dialed
	Server             // The end that accepted
)

// Handler represents a cloak that disguises the packets of a single peer connection
type Handler interface {
	ID() string                                                          // Returns the unique ID of this handler
	Overhead() int                                                       // Bytes added to each packet
	Wrap(ctx context.Context, side Side, p peer.Peer) (peer.Peer, error) // Wraps a raw peer, running any handshake first, one handler instance per peer
}

// Handlers represents cloak handler registry
var Handlers = common.NewRegistry[Handler]()

// GetHandler fetches a fresh cloak handler instance by its string ID
func GetHandler(name string) (Handler, error) {
	return Handlers.Get(name)
}

// ListHandlers lists all cloak handler string IDs
func ListHandlers() []string {
	return Handlers.List()
}

// HandlerExists checks whether a cloak handler with specified string ID exists
func HandlerExists(name string) bool {
	return Handlers.Exists(name)
}
