// Package engine runs Turnable clients and servers on top of the connection handlers.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/connection"
)

const defaultBasePort = 10800 // port of the first route when nothing else picks one

// SwitchFunc picks the next target to try once exhausted has run out of retries on its platform
type SwitchFunc func(exhausted *config.ClientTarget) (*config.ClientTarget, error)

// TurnableClient represents a Turnable client
type TurnableClient struct {
	onSwitch SwitchFunc // picks the next platform once the current one exhausts its retries, nil to never switch

	running atomic.Bool // the client is running

	targetMu sync.RWMutex         // guards target, handler and onSwitch across platform switches
	target   *config.ClientTarget // currently active resolved target
	handler  connection.Handler   // connection handler of the currently active target

	out    *connection.EventStream // connectivity events forwarded to the caller, stable across switches
	active *config.ClientTarget    // target of the latest connection attempt that reported, guarded by targetMu

	socketMu     sync.Mutex         // guards the local listeners below
	socket       SocketHandler      // local listeners
	opened       []TargetSocket     // routes the listeners were opened for
	listenAddrs  []string           // addresses the callers asked the routes to listen on, sockets reopen on these
	socketCancel context.CancelFunc // closes the listeners
	socketWG     sync.WaitGroup     // accept loops of the listeners

	started  atomic.Int64 // unix nanos of the start
	up, down atomic.Int64 // traffic of local clients
	channels atomic.Int32 // local clients being piped

	ctx    context.Context    // lives as long as the client
	cancel context.CancelFunc // cancels ctx

	log *slog.Logger // logger
}

// TargetSocket is a route's local listener
type TargetSocket struct {
	RouteID string // Route ID
	Socket  string // Socket protocol
	Addr    string // Address listened on
}

// SetLogger changes the slog logger instance
func (c *TurnableClient) SetLogger(log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	c.log = log
}

// NewTurnableClient creates a new Turnable client fixed to one server and platform entry
func NewTurnableClient(cfg *config.ClientTarget) *TurnableClient {
	return newTurnableClient(cfg, nil)
}

// NewSwitchingClient creates a client that asks onSwitch for a new target when retries run out
func NewSwitchingClient(cfg *config.ClientTarget, onSwitch SwitchFunc) *TurnableClient {
	return newTurnableClient(cfg, onSwitch)
}

// newTurnableClient creates a client, switching platforms through onSwitch when it is set
func newTurnableClient(cfg *config.ClientTarget, onSwitch SwitchFunc) *TurnableClient {
	ctx, cancel := context.WithCancel(context.Background())
	return &TurnableClient{
		onSwitch: onSwitch,
		target:   cfg,
		ctx:      ctx,
		cancel:   cancel,
		log:      slog.Default(),
	}
}

// Target returns the currently active resolved target
func (c *TurnableClient) Target() *config.ClientTarget {
	c.targetMu.RLock()
	defer c.targetMu.RUnlock()
	return c.target
}

// ActiveTarget returns the target the tunnel is on or connecting through, which lags Target after Retarget
func (c *TurnableClient) ActiveTarget() *config.ClientTarget {
	c.targetMu.RLock()
	defer c.targetMu.RUnlock()
	if c.active != nil {
		return c.active
	}
	return c.target
}

// CanRetarget reports whether a running client can follow target without reopening its tunnel routes
func (c *TurnableClient) CanRetarget(target *config.ClientTarget) bool {
	if !c.IsRunning() || target.Type != c.Target().Type {
		return false
	}

	c.socketMu.Lock()
	defer c.socketMu.Unlock()
	if len(target.Routes) != len(c.opened) {
		return false
	}
	for i, r := range target.Routes {
		if r.ID != c.opened[i].RouteID || r.Socket != c.opened[i].Socket {
			return false
		}
	}
	return true
}

// Retarget makes the client follow target and onSwitch from its next reconnect on, keeping the live connection
func (c *TurnableClient) Retarget(target *config.ClientTarget, onSwitch SwitchFunc) {
	c.targetMu.Lock()
	defer c.targetMu.Unlock()
	c.onSwitch = onSwitch
	c.target = target
	if h, ok := c.handler.(connection.Retargetable); ok {
		h.Retarget(target)
	}
}

// activeHandler returns the connection handler of the currently active target
func (c *TurnableClient) activeHandler() connection.Handler {
	c.targetMu.RLock()
	defer c.targetMu.RUnlock()
	return c.handler
}

// Start starts the Turnable client
func (c *TurnableClient) Start(listenAddrs []string) error {
	if !c.running.CompareAndSwap(false, true) {
		return errors.New("already running")
	}

	success := false
	defer func() {
		if !success {
			c.running.Store(false)
		}
	}()

	target := c.Target()
	if err := target.Validate(); err != nil {
		return fmt.Errorf("failed to validate client config: %w", err)
	}

	c.socket.SetLogger(c.log)

	addrs, err := c.routeAddrs(target, listenAddrs)
	if err != nil {
		return err
	}

	c.out = connection.NewEventStream()

	// The listeners open before the backend so a config update arriving with the first
	// session can already move them, instead of racing it
	routes := make([]TargetSocket, len(target.Routes))
	for i, r := range target.Routes {
		routes[i] = TargetSocket{RouteID: r.ID, Socket: r.Socket, Addr: addrs[i]}
	}

	c.socketMu.Lock()
	c.listenAddrs = listenAddrs
	err = c.openSockets(routes)
	c.socketMu.Unlock()
	if err != nil {
		c.cancel()
		c.out.Close()
		return err
	}

	if err := c.connectBackend(target); err != nil {
		c.socketMu.Lock()
		c.closeSockets()
		c.socketMu.Unlock()
		c.out.Close()
		return fmt.Errorf("connect: %w", err)
	}

	c.started.Store(time.Now().UnixNano())
	success = true
	return nil
}

// routeAddrs picks the local address of every route of target
func (c *TurnableClient) routeAddrs(target *config.ClientTarget, listenAddrs []string) ([]string, error) {
	hints, warnings := target.PortHints()
	for _, w := range warnings {
		c.log.Warn(w)
	}

	addrs := make([]string, len(target.Routes))
	for i := range target.Routes {
		addr, err := routeListenAddr(listenAddrs, i, hints[i])
		if err != nil {
			return nil, err
		}
		addrs[i] = addr
	}
	return addrs, nil
}

// openSockets opens the local listener of every route, closing all of them if one fails. socketMu must be held
func (c *TurnableClient) openSockets(routes []TargetSocket) error {
	ctx, cancel := context.WithCancel(c.ctx)
	c.socketCancel = cancel

	for i, route := range routes {
		acceptCh, err := c.socket.Open(ctx, route.Socket, route.Addr)
		if err != nil {
			c.closeSockets()
			return fmt.Errorf("open tunnel for route %d (%s): %w", i, route.RouteID, err)
		}

		c.socketWG.Add(1)
		go c.acceptRouteClients(acceptCh, byte(i))
	}

	c.opened = routes
	return nil
}

// closeSockets closes the local listeners and waits until their ports are free. socketMu must be held
func (c *TurnableClient) closeSockets() {
	c.socketCancel()
	c.socketWG.Wait()
}

// Rebind moves the local listeners to new addresses without touching the tunnel
func (c *TurnableClient) Rebind(listenAddrs []string) error {
	if !c.IsRunning() {
		return errors.New("not running")
	}

	target := c.Target()
	addrs, err := c.routeAddrs(target, listenAddrs)
	if err != nil {
		return err
	}

	c.socketMu.Lock()
	defer c.socketMu.Unlock()
	c.listenAddrs = listenAddrs

	old := c.opened
	routes := slices.Clone(old)
	for i := range routes {
		routes[i].Addr = addrs[i]
	}

	c.closeSockets()
	if err := c.openSockets(routes); err != nil {
		return errors.Join(err, c.openSockets(old))
	}
	return nil
}

// liveTarget adopts a target the server updated live, reopening the route listeners that changed.
// The route set is fixed by the session, an update with another one is left to a full restart.
func (c *TurnableClient) liveTarget(target *config.ClientTarget) {
	c.socketMu.Lock()
	defer c.socketMu.Unlock()

	if c.ctx.Err() != nil || c.opened == nil {
		return
	}
	if len(target.Routes) != len(c.opened) {
		c.log.Warn("ignoring a live config update with a different route set")
		return
	}

	next := make([]TargetSocket, len(target.Routes))
	for i, r := range target.Routes {
		if r.ID != c.opened[i].RouteID {
			c.log.Warn("ignoring a live config update with a different route set")
			return
		}
		next[i] = TargetSocket{RouteID: r.ID, Socket: r.Socket}
	}

	addrs, err := c.routeAddrs(target, c.listenAddrs)
	if err != nil {
		c.log.Warn("failed to pick listen addresses for a live config update", "error", err)
		return
	}
	for i := range next {
		next[i].Addr = addrs[i]
	}
	if slices.Equal(c.opened, next) {
		return
	}

	old := c.opened
	c.closeSockets()
	if err := c.openSockets(next); err != nil {
		c.log.Error("failed to reopen the route listeners after a live config update", "error", err)
		_ = c.openSockets(old)
		return
	}
	c.log.Info("route listeners follow the updated config")
}

// Sockets returns the local listeners of a running client
func (c *TurnableClient) Sockets() []TargetSocket {
	if !c.IsRunning() {
		return nil
	}

	c.socketMu.Lock()
	defer c.socketMu.Unlock()
	return slices.Clone(c.opened)
}

// ClientStats represents the traffic of a client's local applications
type ClientStats struct {
	Started  time.Time // When the client started, zero if it never did
	Usage    Usage     // Up is what local applications sent into the tunnel, Down what came back
	Channels int       // Local connections being carried
}

// Stats returns the traffic of the client since it started
func (c *TurnableClient) Stats() ClientStats {
	st := ClientStats{Usage: Usage{Up: c.up.Load(), Down: c.down.Load()}, Channels: int(c.channels.Load())}
	if n := c.started.Load(); n != 0 {
		st.Started = time.Unix(0, n)
	}
	return st
}

// connectBackend starts target's connection handler and begins forwarding its events
func (c *TurnableClient) connectBackend(target *config.ClientTarget) error {
	connHandler, err := connection.GetHandler(target.Type)
	if err != nil {
		return fmt.Errorf("get connection handler: %w", err)
	}

	connHandler.SetLogger(c.log)

	// The hook goes in before Connect so an update arriving with the first session cannot be missed
	if lu, ok := connHandler.(connection.LiveUpdatable); ok {
		lu.OnLiveUpdate(c.liveTarget)
	}

	events, err := connHandler.Connect(target)
	if err != nil {
		_ = connHandler.Close()
		return err
	}

	c.targetMu.Lock()
	if c.ctx.Err() != nil {
		c.targetMu.Unlock()
		_ = connHandler.Close()
		return c.ctx.Err()
	}
	c.target = target
	c.handler = connHandler
	c.targetMu.Unlock()

	go c.forwardEvents(target, connHandler, events)
	return nil
}

// forwardEvents republishes backend events and switches platforms once retries run out
func (c *TurnableClient) forwardEvents(target *config.ClientTarget, handler connection.Handler, events <-chan connection.ConnectEvent) {
	var last connection.ConnectEvent
	for ev := range events {
		last = ev
		c.targetMu.Lock()
		c.active = c.target
		c.targetMu.Unlock()
		c.out.Publish(ev)
	}

	c.targetMu.RLock()
	onSwitch := c.onSwitch
	c.targetMu.RUnlock()

	switchable := onSwitch != nil && c.ctx.Err() == nil && last.Err != nil && errors.Is(last.Err, connection.ErrRetriesExhausted)
	if switchable {
		next, err := onSwitch(target)
		if err == nil {
			if err = c.connectBackend(next); err == nil {
				_ = handler.Close()
				return
			}
			c.log.Error("failed to connect through the next platform", "server", next.ServerID, "platform", next.EntryID, "error", err)
		} else {
			c.log.Error("failed to pick the next platform", "error", err)
		}
	}

	_ = handler.Close()
	_ = c.Stop()
	c.out.Close()
}

// routeListenAddr picks the local address route i listens on
func routeListenAddr(listenAddrs []string, i int, suggested int) (string, error) {
	baseAddr := "127.0.0.1:0"
	if len(listenAddrs) > 0 {
		baseAddr = listenAddrs[0]
	}

	baseHost, basePortStr, err := net.SplitHostPort(baseAddr)
	if err != nil {
		return "", fmt.Errorf("invalid base listen address %q: %w", baseAddr, err)
	}

	basePort, err := strconv.Atoi(basePortStr)
	if err != nil {
		return "", fmt.Errorf("invalid port in base listen address %q: %w", baseAddr, err)
	}

	host, port := baseHost, defaultBasePort+i
	if i < len(listenAddrs) {
		h, p, err := net.SplitHostPort(listenAddrs[i])
		if err != nil {
			return "", fmt.Errorf("invalid listen address %q: %w", listenAddrs[i], err)
		}
		if p != "0" {
			return listenAddrs[i], nil
		}
		host = h
	} else if basePort != 0 {
		port = basePort + i
	}

	if suggested != 0 {
		port = suggested
	}

	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// IsRunning returns whether the Turnable client is currently running
func (c *TurnableClient) IsRunning() bool {
	return c.running.Load()
}

// Events returns connectivity changes, stable across platform switches
func (c *TurnableClient) Events() <-chan connection.ConnectEvent {
	return c.out.Chan()
}

// Stop stops the Turnable client
func (c *TurnableClient) Stop() error {
	if !c.running.CompareAndSwap(true, false) {
		return errors.New("not running")
	}

	c.cancel()

	// The ports are free once this returns, so a rebuilt client can take them
	c.socketMu.Lock()
	c.socketWG.Wait()
	c.socketMu.Unlock()

	if h := c.activeHandler(); h != nil {
		return h.Disconnect()
	}

	return nil
}

// acceptRouteClients handles local clients of a route until its listener closes
func (c *TurnableClient) acceptRouteClients(acceptCh <-chan AcceptedClient, routeIdx byte) {
	defer c.socketWG.Done()
	for client := range acceptCh {
		go c.handleClient(client, routeIdx)
	}
}

// countStream counts what passes through a local client connection
type countStream struct {
	io.ReadWriteCloser
	client *TurnableClient
}

// Read reads from the local application and counts it as upload
func (s *countStream) Read(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Read(p)
	if n > 0 {
		s.client.up.Add(int64(n))
	}
	return n, err
}

// Write writes to the local application and counts it as download
func (s *countStream) Write(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Write(p)
	if n > 0 {
		s.client.down.Add(int64(n))
	}
	return n, err
}

// CloseWrite finishes the sending side to the application when the connection supports it
func (s *countStream) CloseWrite() error {
	if cw, ok := s.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("connection has no half-close")
}

// handleClient pipes a local client through a new channel, closing it while disconnected
func (c *TurnableClient) handleClient(local AcceptedClient, routeIdx byte) {
	handler := c.activeHandler()
	if handler == nil {
		c.log.Warn("no active handler for local client")
		_ = local.Stream.Close()
		return
	}

	channel, err := handler.OpenChannel(routeIdx)
	if err != nil {
		_ = local.Stream.Close()
		return
	}

	c.log.Debug("piping local client to channel", "route_idx", routeIdx)
	c.channels.Add(1)
	defer c.channels.Add(-1)
	pipeStreams(&countStream{ReadWriteCloser: local.Stream, client: c}, channel)
}
