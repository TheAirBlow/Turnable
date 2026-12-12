package direct

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/connection"
	platformpkg "github.com/theairblow/turnable/pkg/platform"
)

// Handler establishes a direct raw UDP connection to a gateway
type Handler struct {
	running atomic.Bool // the handler is connected

	cancel          context.CancelFunc      // cancels the current session
	peerConn        *connection.PeerConn    // peer aggregator
	clientConfig    *config.ClientTarget    // config being connected with
	reconnecting    atomic.Bool             // a full reconnect is running
	reconnectMu     sync.Mutex              // serializes session setup
	stateMu         sync.RWMutex            // guards the client state
	reconnectCtx    context.Context         // lifetime context for reconnects
	reconnectCancel context.CancelFunc      // cancels reconnectCtx
	events          *connection.EventStream // connectivity events for the caller

	log *slog.Logger // logger
}

// SetLogger changes the slog logger instance
func (D *Handler) SetLogger(log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	D.log = log
}

// ID returns the unique ID of this handler
func (D *Handler) ID() string { return "direct" }

// Start starts the server listener
func (D *Handler) Start(_ string, _ *config.ServerConfig, _ providers.Provider) error {
	return errors.New("direct handler does not support server mode")
}

// Stop stops the server listener
func (D *Handler) Stop() error {
	return errors.New("direct handler does not support server mode")
}

// AcceptClients accepts and emits new authenticated server clients
func (D *Handler) AcceptClients(_ context.Context) (<-chan connection.ServerClient, error) {
	return nil, errors.New("direct handler does not support server mode")
}

// Connect connects to a remote server, returning a channel of connectivity transitions
func (D *Handler) Connect(cfg *config.ClientTarget) (<-chan connection.ConnectEvent, error) {
	if !D.running.CompareAndSwap(false, true) {
		return nil, errors.New("already running")
	}
	if D.log == nil {
		D.log = slog.Default()
	}

	success := false
	defer func() {
		if !success {
			D.running.Store(false)
		}
	}()

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	if cfg.Type != config.TypeDirect {
		return nil, fmt.Errorf("invalid type: %s (must be direct)", cfg.Type)
	}

	D.log.Warn("using a direct connection is dangerous, please reconsider!")

	reconnectCtx, reconnectCancel := context.WithCancel(context.Background())
	events := connection.NewEventStream()
	D.stateMu.Lock()
	D.clientConfig = cfg
	D.reconnectCtx = reconnectCtx
	D.reconnectCancel = reconnectCancel
	D.events = events
	D.stateMu.Unlock()

	connection.RunReconnectLoop(reconnectCtx, D.log, &D.reconnecting, events, "initial connect", cfg.Server.Fallback.Retries, D.connectSession)

	success = true
	return events.Chan(), nil
}

// OpenChannel opens a new logical data channel
func (D *Handler) OpenChannel(_ byte) (net.Conn, error) {
	if !D.running.Load() {
		return nil, errors.New("not running")
	}
	if D.reconnecting.Load() {
		return nil, connection.ErrReconnecting
	}
	D.stateMu.RLock()
	peerConn := D.peerConn
	D.stateMu.RUnlock()
	if peerConn == nil {
		return nil, errors.New("direct: no active connection")
	}
	return peerConn, nil
}

// Disconnect gracefully tears down all peer connections
func (D *Handler) Disconnect() error {
	if !D.running.CompareAndSwap(true, false) {
		return nil
	}
	D.stateMu.Lock()
	cancel := D.cancel
	peerConn := D.peerConn
	reconnectCancel := D.reconnectCancel
	events := D.events
	D.cancel = nil
	D.peerConn = nil
	D.reconnectCtx = nil
	D.reconnectCancel = nil
	D.clientConfig = nil
	D.events = nil
	D.stateMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if reconnectCancel != nil {
		reconnectCancel()
	}
	if events != nil {
		events.Close()
	}
	if peerConn != nil {
		return peerConn.Close()
	}
	return nil
}

// Close forcibly closes the connection
func (D *Handler) Close() error {
	return D.Disconnect()
}

// directWatchPlatform watches platform signaling events
func directWatchPlatform(ctx context.Context, events <-chan platformpkg.Event, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				log.Debug("direct signaling monitor stopped: event stream closed")
				return
			}
			if event.Type == platformpkg.EventCallEnded {
				log.Debug("direct signaling reported call ended", "metadata", event.Metadata)
			}
		}
	}
}
