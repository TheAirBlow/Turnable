package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/connection"
)

// activityReportEvery is how often changes in the live user, session and tunnel counts are logged
const activityReportEvery = 5 * time.Second

// TurnableServer represents a Turnable server
type TurnableServer struct {
	ID       string               // Server ID
	Config   *config.ServerConfig // Server config
	Provider providers.Provider   // User and route provider

	running atomic.Bool        // the server is running
	handler connection.Handler // connection handler

	ctx    context.Context    // lives as long as the server
	cancel context.CancelFunc // cancels ctx

	tr  *tracker     // usage and live tunnels
	log *slog.Logger // logger
}

// SetLogger changes the slog logger instance
func (s *TurnableServer) SetLogger(log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	s.log = log
}

// NewTurnableServer creates a new Turnable server from the specified Config and Provider
func NewTurnableServer(id string, cfg *config.ServerConfig, provider providers.Provider) *TurnableServer {
	ctx, cancel := context.WithCancel(context.Background())
	return &TurnableServer{
		ID:       id,
		Config:   cfg,
		Provider: provider,
		ctx:      ctx,
		cancel:   cancel,
		tr:       newTracker(),
		log:      slog.Default(),
	}
}

// Start starts the Turnable server
func (s *TurnableServer) Start() error {
	if !s.running.CompareAndSwap(false, true) {
		return errors.New("already running")
	}

	success := false
	defer func() {
		if !success {
			s.running.Store(false)
		}
	}()

	socket := SocketHandler{}
	socket.SetLogger(s.log)

	if err := s.Config.Validate(); err != nil {
		return fmt.Errorf("failed to validate server config: %w", err)
	}

	if err := s.Config.ValidateUsers(s.ID, s.Provider); err != nil {
		return fmt.Errorf("failed to validate users: %w", err)
	}

	connHandler, err := connection.GetHandler(s.Config.ConnType())
	if err != nil {
		return fmt.Errorf("get connection handler: %w", err)
	}

	connHandler.SetLogger(s.log)

	if err := connHandler.Start(s.ID, s.Config, s.Provider); err != nil {
		_ = connHandler.Stop()
		return fmt.Errorf("start handler: %w", err)
	}

	s.handler = connHandler

	go s.acceptClients(connHandler, socket)
	go s.reportActivity()

	success = true
	return nil
}

// reportActivity logs the live user, session and tunnel counts whenever they changed
func (s *TurnableServer) reportActivity() {
	ticker := time.NewTicker(activityReportEvery)
	defer ticker.Stop()
	var last ServerStats
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}

		st := s.Stats()
		if st.Users == last.Users && st.Sessions == last.Sessions && st.Channels == last.Channels {
			continue
		}
		s.log.Info("server activity changed", "users", st.Users, "sessions", st.Sessions, "tunnels", st.Channels)
		last = st
	}
}

// IsRunning returns whether the Turnable server is currently running
func (s *TurnableServer) IsRunning() bool {
	return s.running.Load()
}

// Stop stops the Turnable server
func (s *TurnableServer) Stop() error {
	if !s.running.CompareAndSwap(true, false) {
		return errors.New("not running")
	}

	s.cancel()

	var err error
	if s.handler != nil {
		err = s.handler.Stop()
	}

	if s.Provider != nil {
		err = errors.Join(err, s.Provider.Stop())
	}

	return err
}

// acceptClients accepts authenticated clients and handles them
func (s *TurnableServer) acceptClients(handler connection.Handler, socket SocketHandler) {
	clientCh, err := handler.AcceptClients(s.ctx)
	if err != nil {
		s.log.Warn("accept clients failed", "error", err)
		return
	}

	for client := range clientCh {
		if len(client.Routes) == 0 || client.User == nil {
			s.log.Warn("dropping client with incomplete metadata", "addr", client.Address)
			_ = client.Conn.Close()
			continue
		}

		go s.handleClient(client, socket)
	}
}

// handleClient dials the backend route and pipes the client's channel through it
func (s *TurnableServer) handleClient(client connection.ServerClient, socket SocketHandler) {
	if int(client.RouteIdx) >= len(client.Routes) {
		s.log.Warn("invalid route index", "addr", client.Address, "route_idx", client.RouteIdx, "routes", len(client.Routes))
		_ = client.Conn.Close()
		return
	}

	route := &client.Routes[client.RouteIdx]
	routeCtx, routeCancel := context.WithCancel(s.ctx)
	defer routeCancel()

	routeIO, err := socket.Connect(routeCtx, route)
	if err != nil {
		s.log.Warn("failed to connect to route", "addr", client.Address, "route", route.ID, "error", err)
		_ = client.Conn.Close()
		return
	}

	s.log.Debug("piping client to route", "addr", client.Address, "route", route.ID, "session", client.SessionUUID)
	ch := s.tr.open(client.User.UUID, client.SessionUUID, route.ID, client.Address, func() { _ = client.Conn.Close() })
	defer s.tr.done(ch)
	pipeStreams(&countConn{Conn: client.Conn, ch: ch}, routeIO)
}
