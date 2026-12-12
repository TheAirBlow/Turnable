// Package direct relays raw datagrams through platform peers straight to a UDP gateway.
package direct

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
)

// Client timings
const (
	dialTimeout    = 10 * time.Second
	peerCheckEvery = time.Second
)

// Handler relays raw datagrams through platform peers straight to a UDP gateway
type Handler struct {
	running atomic.Bool

	mu        sync.RWMutex
	target    *config.ClientTarget
	plat      platform.Session
	peers     []peer.Peer
	next      int
	incoming  chan []byte
	ctx       context.Context
	cancel    context.CancelFunc
	events    *connection.EventStream
	reconnect atomic.Bool

	log *slog.Logger
}

// SetLogger changes the slog logger instance
func (D *Handler) SetLogger(log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	D.log = log
}

// logger returns the configured logger or the default one
func (D *Handler) logger() *slog.Logger {
	if D.log == nil {
		return slog.Default()
	}
	return D.log
}

// ID returns the unique ID of this handler
func (D *Handler) ID() string { return config.TypeDirect }

// Start is unsupported, direct mode has no server
func (D *Handler) Start(string, *config.ServerConfig, providers.Provider) error {
	return errors.New("direct handler does not support server mode")
}

// Stop is unsupported, direct mode has no server
func (D *Handler) Stop() error {
	return errors.New("direct handler does not support server mode")
}

// AcceptClients is unsupported, direct mode has no server
func (D *Handler) AcceptClients(context.Context) (<-chan connection.ServerClient, error) {
	return nil, errors.New("direct handler does not support server mode")
}

// Connect opens the platform and keeps the configured number of peers to the gateway
func (D *Handler) Connect(target *config.ClientTarget) (<-chan connection.ConnectEvent, error) {
	if !D.running.CompareAndSwap(false, true) {
		return nil, errors.New("already connected")
	}
	D.ctx, D.cancel = context.WithCancel(context.Background())
	D.target = target
	D.events = connection.NewEventStream()
	D.incoming = make(chan []byte, 1024)

	connection.RunReconnectLoop(D.ctx, D.logger(), &D.reconnect, D.events, connection.ReasonInitialConnect, target.Retries(), D.open)
	return D.events.Chan(), nil
}

// Retarget replaces the target used by the next reconnect
func (D *Handler) Retarget(target *config.ClientTarget) {
	D.mu.Lock()
	defer D.mu.Unlock()
	D.target = target
}

// currentTarget returns the target the next reconnect uses
func (D *Handler) currentTarget() *config.ClientTarget {
	D.mu.RLock()
	defer D.mu.RUnlock()
	return D.target
}

// open authorizes with the platform and starts maintaining peers
func (D *Handler) open() error {
	target := D.currentTarget()
	handler, err := platform.NewHandler(target.Entry)
	if err != nil {
		return err
	}
	handler.SetLogger(D.logger())
	plat, err := handler.Open(D.ctx, platform.OpenRequest{Gateway: target.Server.Gateway, Cloak: target.Server.Cloak})
	if err != nil {
		return err
	}
	if connection.QuitAfterAuth() {
		D.logger().Info("quit_after_auth set, disconnecting")
		_ = plat.Close()
		return connection.ErrQuitAfterAuth
	}

	if err := D.addPeer(plat); err != nil {
		_ = plat.Close()
		return err
	}
	D.mu.Lock()
	D.plat = plat
	D.mu.Unlock()
	go D.maintain(plat)
	return nil
}

// addPeer dials a peer and starts reading from it
func (D *Handler) addPeer(plat platform.Session) error {
	ctx, cancel := context.WithTimeout(D.ctx, dialTimeout)
	defer cancel()
	p, err := plat.Dial(ctx)
	if err != nil {
		return err
	}
	D.mu.Lock()
	D.peers = append(D.peers, p)
	D.mu.Unlock()
	go D.read(p)
	return nil
}

// read forwards a peer's packets to the channel and drops the peer once it fails
func (D *Handler) read(p peer.Peer) {
	buf := make([]byte, 65536)
	for {
		n, err := p.ReadPacket(buf)
		if err != nil {
			D.mu.Lock()
			for i, cur := range D.peers {
				if cur == p {
					D.peers = append(D.peers[:i], D.peers[i+1:]...)
					break
				}
			}
			D.mu.Unlock()
			return
		}
		select {
		case D.incoming <- append([]byte(nil), buf[:n]...):
		default:
		}
	}
}

// maintain tops the peer count up to the configured number
func (D *Handler) maintain(plat platform.Session) {
	want := D.currentTarget().Entry.Peers()
	if max := plat.MaxPeers(); max > 0 && want > max {
		want = max
	}
	ticker := time.NewTicker(peerCheckEvery)
	defer ticker.Stop()
	for {
		select {
		case <-D.ctx.Done():
			return
		case <-ticker.C:
		}
		D.mu.RLock()
		have := len(D.peers)
		D.mu.RUnlock()
		if have < want {
			if err := D.addPeer(plat); err != nil {
				D.logger().Warn("failed to add peer", "error", err)
			}
		}
	}
}

// OpenChannel returns a datagram conn spreading writes across every peer
func (D *Handler) OpenChannel(byte) (net.Conn, error) {
	if !D.running.Load() {
		return nil, connection.ErrReconnecting
	}
	return &channel{h: D}, nil
}

// Disconnect closes every peer and stops reconnecting
func (D *Handler) Disconnect() error { return D.Close() }

// Close closes every peer and stops reconnecting
func (D *Handler) Close() error {
	if !D.running.CompareAndSwap(true, false) {
		return nil
	}
	D.cancel()
	D.mu.Lock()
	peers, plat := D.peers, D.plat
	D.peers, D.plat = nil, nil
	D.mu.Unlock()
	for _, p := range peers {
		_ = p.Close()
	}
	if plat != nil {
		_ = plat.Close()
	}
	D.events.Close()
	return nil
}

// channel is the local side of a direct relay, one datagram per Read and Write
type channel struct {
	h      *Handler
	closed atomic.Bool
}

// Read returns the next packet from any peer
func (c *channel) Read(b []byte) (int, error) {
	select {
	case pkt := <-c.h.incoming:
		return copy(b, pkt), nil
	case <-c.h.ctx.Done():
		return 0, net.ErrClosed
	}
}

// Write sends a packet on the next peer in turn
func (c *channel) Write(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.h.mu.Lock()
	if len(c.h.peers) == 0 {
		c.h.mu.Unlock()
		return len(b), nil
	}
	p := c.h.peers[c.h.next%len(c.h.peers)]
	c.h.next++
	c.h.mu.Unlock()
	_, err := p.WritePacket(b)
	return len(b), err
}

// Close stops writes on this channel
func (c *channel) Close() error { c.closed.Store(true); return nil }

// LocalAddr returns nil, the channel has no address
func (c *channel) LocalAddr() net.Addr { return nil }

// RemoteAddr returns nil, the channel has no address
func (c *channel) RemoteAddr() net.Addr { return nil }

// SetDeadline does nothing
func (c *channel) SetDeadline(time.Time) error { return nil }

// SetReadDeadline does nothing
func (c *channel) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline does nothing
func (c *channel) SetWriteDeadline(time.Time) error { return nil }
