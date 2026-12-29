// Package platform authorizes with platforms and hands out peer connections.
package platform

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/peer"
)

// ErrNeedsExternalSignaling means a platform needs a signaling_only platform to finish its handshake
var ErrNeedsExternalSignaling = errors.New("platform needs external signaling")

// ExternalSignalingError carries the request a platform wants relayed through external signaling
type ExternalSignalingError struct {
	Request []byte // Platform-defined request sent to the server's side of the platform
	Err     error  // Why the platform's own signaling failed
}

// Error describes the failure
func (e *ExternalSignalingError) Error() string {
	return fmt.Sprintf("%v: %v", ErrNeedsExternalSignaling, e.Err)
}

// Is matches ErrNeedsExternalSignaling
func (e *ExternalSignalingError) Is(target error) bool { return target == ErrNeedsExternalSignaling }

// Unwrap returns why signaling failed
func (e *ExternalSignalingError) Unwrap() error { return e.Err }

// OpenRequest describes how a client wants to reach the server through a platform
type OpenRequest struct {
	Gateway  string // Server gateway address, empty when the platform does not relay to one
	Cloak    string // Cloak applied to every peer, none when empty
	External []byte // Server's answer to an earlier ExternalSignalingError, nil on the first attempt
	Peers    int    // Peers the client wants to keep joined
	Relay    Relay  // Runs a platform handshake over a raw peer to the server, nil when the caller cannot
}

// Relay performs the secure handshake and authorization with the server over p, then carries request to
// the server's side of the platform and returns its answer
type Relay func(ctx context.Context, p peer.Peer, request []byte) ([]byte, error)

// Handler represents a platform that hands out peer connections
type Handler interface {
	ID() string                                                 // Returns the unique ID of this handler
	SetLogger(log *slog.Logger)                                 // Changes the slog logger instance
	Open(ctx context.Context, req OpenRequest) (Session, error) // Authorizes with the platform and prepares peers
}

// Session is an authorized platform session handing out peers
type Session interface {
	Dial(ctx context.Context) (peer.Peer, error) // Opens one more peer with the cloak already applied
	MaxPeers() int                               // Maximum peers the session can hold at once, 0 for unlimited
	Close() error                                // Closes the session, its peers stay usable until closed
}

// MTUReporter is implemented by platforms that know the payload their peers carry
type MTUReporter interface {
	PeerMTU(linkMTU int) int // Payload a peer carries over a link of the given MTU, before the cloak
}

// ExternalSignalingServer is implemented by platforms whose server side answers relayed handshakes
type ExternalSignalingServer interface {
	HandleExternalSignaling(ctx context.Context, request []byte) ([]byte, error)
}

// Listener is the server side of a platform that receives peers through the platform itself
type Listener interface {
	ExternalSignalingServer
	Accept() <-chan peer.Peer // Peers clients opened, not cloaked yet
	Close() error             // Stops listening
}

// Server is implemented by platforms whose server side receives peers through the platform instead of a gateway
type Server interface {
	Serve(ctx context.Context) (Listener, error) // Starts listening, nil when the entry's mode needs no listener
}

// Handlers represents platform Handler registry
var Handlers = common.NewRegistry[Handler]()

// GetHandler fetches a platform Handler by its string ID
func GetHandler(name string) (Handler, error) {
	return Handlers.Get(name)
}

// ListHandlers lists all platform Handler string IDs
func ListHandlers() []string {
	return Handlers.List()
}

// HandlerExists checks whether a platform Handler with specified string ID exists
func HandlerExists(name string) bool {
	return Handlers.Exists(name)
}

// NewHandler creates the handler of an entry's platform and applies the entry's sections to it
func NewHandler(entry config.PlatformEntry) (Handler, error) {
	handler, err := Handlers.Get(entry.Platform)
	if err != nil {
		return nil, err
	}

	if configurer, ok := handler.(config.PlatformConfigurer); ok {
		if err := configurer.Configure(entry.Sections); err != nil {
			return nil, err
		}
	}

	return handler, nil
}

// Cloak wraps a raw peer with a fresh instance of the named cloak
func Cloak(ctx context.Context, name string, side cloak.Side, p peer.Peer) (peer.Peer, error) {
	if name == "" {
		name = "none"
	}
	c, err := cloak.GetHandler(name)
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	wrapped, err := c.Wrap(ctx, side, p)
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	return wrapped, nil
}
