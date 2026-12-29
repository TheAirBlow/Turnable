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
	listeners    map[string]platform.Listener     // platform entries receiving peers through their own platform
	sessMu       sync.Mutex                       // guards sessions
	sessions     map[*signal.Session]*sessionInfo // authorized data sessions that are still open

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
	D.sessMu.Lock()
	D.sessions = map[*signal.Session]*sessionInfo{}
	D.sessMu.Unlock()

	if err := D.listen(ctx); err != nil {
		cancel()
		D.running.Store(false)
		return errors.Join(err, hub.Close(), D.peers.Close())
	}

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
	errs := []error{D.hub.Close(), D.peers.Close()}
	for _, l := range D.listeners {
		errs = append(errs, l.Close())
	}
	return errors.Join(errs...)
}

// AcceptClients emits a ServerClient for every stream opened by an authorized client
func (D *Handler) AcceptClients(ctx context.Context) (<-chan connection.ServerClient, error) {
	if D.clients == nil {
		return nil, errors.New("server is not started")
	}
	return D.clients, nil
}

// listen starts the platforms of the config that receive peers through the platform itself
func (D *Handler) listen(ctx context.Context) error {
	D.listeners = map[string]platform.Listener{}
	for _, id := range D.serverConfig.Platforms.IDs() {
		entry, _ := D.serverConfig.Platforms.Get(id)
		handler, err := platform.NewHandler(entry)
		if err != nil {
			return err
		}
		handler.SetLogger(D.logger())
		server, ok := handler.(platform.Server)
		if !ok {
			continue
		}
		l, err := server.Serve(ctx)
		if err != nil {
			return fmt.Errorf("platform %s: %w", id, err)
		}
		if l == nil {
			continue
		}
		D.listeners[id] = l
		go D.serveListener(ctx, l)
	}
	return nil
}

// serveListener hands every peer a platform receives to the signaling hub
func (D *Handler) serveListener(ctx context.Context, l platform.Listener) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-l.Accept():
			go D.serveRaw(ctx, p)
		}
	}
}

// servePeers uncloaks incoming gateway peers and hands them to the signaling hub
func (D *Handler) servePeers(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-D.peers.Accept():
			go D.serveRaw(ctx, p)
		}
	}
}

// serveRaw uncloaks a peer and hands it to the signaling hub
func (D *Handler) serveRaw(ctx context.Context, p peer.Peer) {
	cloaked, err := platform.Cloak(ctx, D.serverConfig.Cloak, cloak.Server, p)
	if err != nil {
		D.logger().Warn("failed to apply cloak", "addr", p.RemoteAddr(), "error", err)
		return
	}
	D.hub.Serve(cloaked)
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
			D.trackSession(s, info)
			go func() {
				<-s.Done()
				D.untrackSession(s)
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
			go D.serveControl(ctx, st, s, info)
			continue
		}
		if int(st.Route()) >= len(info.routes) {
			_ = st.Close()
			continue
		}

		user, routes, err := D.authorizeStream(info, st)
		if err != nil {
			_ = st.Close()
			if errors.Is(err, errRevoked) {
				D.logger().Info("closing session that lost its access", "user", info.user.UUID, "session", sessionID, "reason", err)
				_ = s.Close()
				return
			}
			D.logger().Debug("rejected stream", "user", info.user.UUID, "session", sessionID, "error", err)
			continue
		}

		var addr net.Addr = st.RemoteAddr()
		if links := s.Links(); len(links) > 0 {
			addr = links[0].Peer.RemoteAddr()
		}
		client := connection.ServerClient{
			Address:     addr,
			Conn:        st,
			User:        user,
			Routes:      routes,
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

// trackSession registers an authorized data session
func (D *Handler) trackSession(s *signal.Session, info *sessionInfo) {
	D.sessMu.Lock()
	defer D.sessMu.Unlock()
	if D.sessions != nil {
		D.sessions[s] = info
	}
}

// untrackSession forgets a session that ended
func (D *Handler) untrackSession(s *signal.Session) {
	D.sessMu.Lock()
	defer D.sessMu.Unlock()
	delete(D.sessions, s)
}

// kickSessions closes every tracked session the match accepts and returns how many it closed
func (D *Handler) kickSessions(match func(*signal.Session, *sessionInfo) bool) int {
	D.sessMu.Lock()
	var victims []*signal.Session
	for s, info := range D.sessions {
		if match(s, info) {
			victims = append(victims, s)
		}
	}
	D.sessMu.Unlock()

	for _, s := range victims {
		_ = s.Close()
	}
	return len(victims)
}

// KickUser closes every session of a user and returns how many it closed
func (D *Handler) KickUser(uuid string) int {
	return D.kickSessions(func(_ *signal.Session, info *sessionInfo) bool { return info.user.UUID == uuid })
}

// KickSession closes the session with the given hex ID and returns how many it closed
func (D *Handler) KickSession(id string) int {
	return D.kickSessions(func(s *signal.Session, _ *sessionInfo) bool { return strconv.FormatUint(s.ID, 16) == id })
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
	if l := D.listeners[req.Platform]; l != nil {
		return l.HandleExternalSignaling(context.Background(), req.Request)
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
	mu         sync.RWMutex
	target     *config.ClientTarget
	session    *clientSession
	events     *connection.EventStream
	ctx        context.Context
	cancel     context.CancelFunc
	reconnect  atomic.Bool
	setup      sync.Mutex                 // serializes session setup
	liveUpdate func(*config.ClientTarget) // engine hook called with every target applied from a server update

	retargeted bool // the target was replaced, so the next reconnect starts a new session
}
