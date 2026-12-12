// Package relay tunnels routes to a Turnable server over the signaling and transport layers.
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/turn"
	"github.com/theairblow/turnable/pkg/signal"
	"github.com/theairblow/turnable/pkg/transport"
)

// Handler represents a relay connection handler, tunneling through a platform to a Turnable server
type Handler struct {
	running atomic.Bool // the handler is started or connected

	// server-side
	serverID     string               // ID of the server being run
	serverConfig *config.ServerConfig // config of the server being run
	provider     providers.Provider   // user and route source
	peers        *peer.UDPHub         // every incoming peer
	hub          *signal.Hub          // sessions built from the peers
	clients      chan connection.ServerClient
	stop         context.CancelFunc

	// client-side
	client clientState

	log *slog.Logger // logger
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
func (D *Handler) ID() string { return config.TypeRelay }

// Start listens for peers and builds sessions from them
func (D *Handler) Start(serverID string, cfg *config.ServerConfig, provider providers.Provider) error {
	if !D.running.CompareAndSwap(false, true) {
		return errors.New("already running")
	}
	D.serverID, D.serverConfig, D.provider = serverID, cfg, provider

	grace, err := cfg.GraceDuration()
	if err != nil {
		D.running.Store(false)
		return err
	}
	hub, err := signal.NewHub(cfg.PrivKey, D.authorize, D.logger())
	if err != nil {
		D.running.Store(false)
		return err
	}
	hub.SetGrace(grace)

	var conn net.PacketConn
	if cfg.Gateway != "" {
		if conn, err = net.ListenPacket("udp", cfg.ListenAddr); err != nil {
			D.running.Store(false)
			return fmt.Errorf("listen on %s: %w", cfg.ListenAddr, err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	D.stop = cancel
	D.hub = hub
	// replies cross the client's TURN leg, so they must fit the TURN-reduced MTU
	D.peers = peer.NewUDPHub(conn, turn.PeerMTU(turn.LinkMTU(), false, true))
	D.clients = make(chan connection.ServerClient, 64)

	go D.servePeers(ctx)
	go D.serveSessions(ctx)
	D.logger().Info("relay server listening", "listen_addr", cfg.ListenAddr, "gateway", cfg.Gateway, "grace", grace)
	return nil
}

// Stop closes every session and the listener
func (D *Handler) Stop() error {
	if !D.running.CompareAndSwap(true, false) {
		return errors.New("not running")
	}
	D.stop()
	return errors.Join(D.hub.Close(), D.peers.Close())
}

// AcceptClients emits a ServerClient for every stream opened by an authorized client
func (D *Handler) AcceptClients(ctx context.Context) (<-chan connection.ServerClient, error) {
	if D.clients == nil {
		return nil, errors.New("server is not started")
	}
	return D.clients, nil
}

// servePeers uncloaks incoming peers and hands them to the signaling hub
func (D *Handler) servePeers(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-D.peers.Accept():
			go func() {
				cloaked, err := platform.Cloak(ctx, D.serverConfig.Cloak, cloak.Server, p)
				if err != nil {
					D.logger().Warn("failed to apply cloak", "addr", p.RemoteAddr(), "error", err)
					return
				}
				D.hub.Serve(cloaked)
			}()
		}
	}
}

// serveSessions starts a transport on every authorized data session
func (D *Handler) serveSessions(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case s := <-D.hub.Accepted():
			info := infoOf(s)
			if info == nil || info.purpose != purposeData {
				continue
			}
			addr := ""
			if links := s.Links(); len(links) > 0 {
				addr = links[0].Peer.RemoteAddr().String()
			}
			D.logger().Info("client connected", "user", info.user.UUID, "addr", addr, "platform", info.platform, "session", s.ID, "routes", len(info.routes))
			go func() {
				<-s.Done()
				D.logger().Info("client disconnected", "user", info.user.UUID, "addr", addr, "platform", info.platform, "session", s.ID)
			}()
			go D.serveStreams(ctx, s, info)
		}
	}
}

// serveStreams emits every stream the client opens on a session
func (D *Handler) serveStreams(ctx context.Context, s *signal.Session, info *sessionInfo) {
	tr := transport.New(s, D.logger().With("session", s.ID))
	defer tr.Close()

	sessionID := strconv.FormatUint(s.ID, 16)
	for {
		st, err := tr.Accept()
		if err != nil {
			return
		}
		if st.Route() == routeControl {
			go D.serveControl(ctx, st, s.Done(), info)
			continue
		}
		if int(st.Route()) >= len(info.routes) {
			_ = st.Close()
			continue
		}

		var addr net.Addr = st.RemoteAddr()
		if links := s.Links(); len(links) > 0 {
			addr = links[0].Peer.RemoteAddr()
		}
		client := connection.ServerClient{
			Address:     addr,
			Conn:        st,
			User:        info.user,
			Routes:      info.routes,
			RouteIdx:    st.Route(),
			SessionUUID: sessionID,
		}
		select {
		case D.clients <- client:
		case <-ctx.Done():
			_ = st.Close()
			return
		}
	}
}

// relayExternalSignaling forwards a relayed handshake to the server side of a data platform
func (D *Handler) relayExternalSignaling(user *providers.User, body []byte) ([]byte, error) {
	var req extSignalRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("failed to parse external signaling request: %w", err)
	}
	entry, err := D.accessibleEntry(user, req.Platform)
	if err != nil {
		return nil, err
	}
	handler, err := platform.NewHandler(entry)
	if err != nil {
		return nil, err
	}
	srv, ok := handler.(platform.ExternalSignalingServer)
	if !ok {
		return nil, fmt.Errorf("platform %s does not accept external signaling", req.Platform)
	}
	return srv.HandleExternalSignaling(context.Background(), req.Request)
}

// clientState is the client side of the handler
type clientState struct {
	mu        sync.RWMutex
	target    *config.ClientTarget
	session   *clientSession
	events    *connection.EventStream
	ctx       context.Context
	cancel    context.CancelFunc
	reconnect atomic.Bool
	setup     sync.Mutex // serializes session setup
}
