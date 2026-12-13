// Package connection defines the connection handlers that tie the other layers together.
package connection

import (
	"context"
	"errors"
	"log/slog"
	"net"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/flags"
)

// init registers the connection flags
func init() {
	flags.Register(flags.Def{
		Key:         "quit_after_auth",
		Kind:        flags.KindBool,
		Default:     "false",
		Description: "disconnect gracefully right after authorizing with the platform",
	})
}

// QuitAfterAuth reports whether a client should disconnect right after platform authorization succeeds
func QuitAfterAuth() bool {
	return flags.Bool("quit_after_auth")
}

// ErrReconnecting is returned when a full reconnect is in progress
var ErrReconnecting = errors.New("full reconnect is in progress")

// ErrFatal marks a server authorization rejection that must not be retried
var ErrFatal = errors.New("server rejected authorization")

// ErrQuitAfterAuth marks a client that disconnected on purpose once the platform authorized it
var ErrQuitAfterAuth = errors.New("disconnected after authorization, quit_after_auth is set")

// ErrRetriesExhausted marks a reconnect loop giving up after its platform's configured retry limit
var ErrRetriesExhausted = errors.New("maximum reconnect retries exhausted")

// ConnectEvent reports a connectivity transition emitted by a Handler's reconnect loop
type ConnectEvent struct {
	Connected bool  // true once a session is live
	Err       error // reason for the transition when Connected is false
}

// Handler represents a connection handler
type Handler interface {
	ID() string                                                                         // Returns the unique ID of this handler
	Start(serverID string, cfg *config.ServerConfig, provider providers.Provider) error // Starts the server listener
	Stop() error                                                                        // Stops the server listener
	AcceptClients(ctx context.Context) (<-chan ServerClient, error)                     // Accepts and emits new authenticated server clients
	Connect(target *config.ClientTarget) (<-chan ConnectEvent, error)                   // Connects to a remote server, streaming connectivity transitions until the loop gives up for good
	OpenChannel(routeIdx byte) (net.Conn, error)                                        // Opens a new logical data channel for the given route index
	Disconnect() error                                                                  // Gracefully disconnects from the current remote server
	Close() error                                                                       // Forcibly closes the current remove server connection
	SetLogger(log *slog.Logger)                                                         // Changes the slog logger instance
}

// Kicker is implemented by server handlers that can end the sessions of a user
type Kicker interface {
	KickUser(uuid string) int  // Closes every session of a user and returns how many it closed
	KickSession(id string) int // Closes the session with the given ID and returns how many it closed
}

// Retargetable is implemented by client handlers that adopt a new target on their next reconnect
type Retargetable interface {
	Retarget(target *config.ClientTarget) // Replaces the target without dropping the live connection
}

// LiveUpdatable is implemented by client handlers whose target the server can update while connected
type LiveUpdatable interface {
	OnLiveUpdate(fn func(target *config.ClientTarget)) // Receives every target applied from a server update
}

// ServerClient represents a server client
type ServerClient struct {
	Address     net.Addr          // IP and port of the client
	Conn        net.Conn          // Client connection
	User        *providers.User   // Authenticated user
	Routes      []providers.Route // All routes authorized for this session
	RouteIdx    byte              // Index into Routes selected for this channel
	SessionUUID string            // Multi-peer session identifier
}

// Handlers represents connection Handler registry
var Handlers = common.NewRegistry[Handler]()

// GetHandler fetches a connection Handler by its string ID
func GetHandler(name string) (Handler, error) {
	return Handlers.Get(name)
}

// ListHandlers lists all connection Handler string IDs
func ListHandlers() []string {
	return Handlers.List()
}

// HandlerExists checks whether a connection Handler with specified string ID exists
func HandlerExists(name string) bool {
	return Handlers.Exists(name)
}
