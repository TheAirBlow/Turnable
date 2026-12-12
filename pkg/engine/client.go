package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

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

	targetMu sync.RWMutex         // guards target and handler across platform switches
	target   *config.ClientTarget // currently active resolved target
	handler  connection.Handler   // connection handler of the currently active target

	out *connection.EventStream // connectivity events forwarded to the caller, stable across switches

	ctx    context.Context    // lives as long as the client
	cancel context.CancelFunc // cancels ctx

	log *slog.Logger // logger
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

// NewSwitchingClient creates a Turnable client that calls onSwitch for a new target instead of
// giving up whenever cfg's platform runs out of retries
func NewSwitchingClient(cfg *config.ClientTarget, onSwitch SwitchFunc) *TurnableClient {
	return newTurnableClient(cfg, onSwitch)
}

// newTurnableClient builds a TurnableClient around cfg, switching platforms through onSwitch when it is not nil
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

	socket := SocketHandler{}
	socket.SetLogger(c.log)

	hints, warnings := target.PortHints()
	for _, w := range warnings {
		c.log.Warn(w)
	}

	addrs := make([]string, len(target.Routes))
	for i := range target.Routes {
		addr, err := routeListenAddr(listenAddrs, i, hints[i])
		if err != nil {
			return err
		}
		addrs[i] = addr
	}

	c.out = connection.NewEventStream()

	if err := c.connectBackend(target); err != nil {
		c.out.Close()
		return fmt.Errorf("connect: %w", err)
	}

	for i, route := range target.Routes {
		acceptCh, err := socket.Open(c.ctx, route.Socket, addrs[i])
		if err != nil {
			c.cancel()
			if h := c.activeHandler(); h != nil {
				_ = h.Disconnect()
				_ = h.Close()
			}
			return fmt.Errorf("open tunnel for route %d (%s): %w", i, route.ID, err)
		}

		go c.acceptRouteClients(acceptCh, byte(i))
	}

	success = true
	return nil
}

// connectBackend starts target's connection handler and begins forwarding its events
func (c *TurnableClient) connectBackend(target *config.ClientTarget) error {
	connHandler, err := connection.GetHandler(target.Type)
	if err != nil {
		return fmt.Errorf("get connection handler: %w", err)
	}

	connHandler.SetLogger(c.log)

	events, err := connHandler.Connect(target)
	if err != nil {
		_ = connHandler.Close()
		return err
	}

	c.targetMu.Lock()
	c.target = target
	c.handler = connHandler
	c.targetMu.Unlock()

	go c.forwardEvents(target, connHandler, events)
	return nil
}

// forwardEvents republishes a backend's events on the client's stable stream. Once the backend
// gives up because its platform ran out of retries, it asks onSwitch for a new target and keeps
// going on that one instead of stopping the client.
func (c *TurnableClient) forwardEvents(target *config.ClientTarget, handler connection.Handler, events <-chan connection.ConnectEvent) {
	var last connection.ConnectEvent
	for ev := range events {
		last = ev
		c.out.Publish(ev)
	}

	switchable := c.onSwitch != nil && c.ctx.Err() == nil && last.Err != nil && errors.Is(last.Err, connection.ErrRetriesExhausted)
	if switchable {
		next, err := c.onSwitch(target)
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

// routeListenAddr picks where route i listens: user port, config suggestion, base port plus i, then defaultBasePort plus i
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

// Events returns the connection handler's connectivity transition stream, stable across platform switches
func (c *TurnableClient) Events() <-chan connection.ConnectEvent {
	return c.out.Chan()
}

// Stop stops the Turnable client
func (c *TurnableClient) Stop() error {
	if !c.running.CompareAndSwap(true, false) {
		return errors.New("not running")
	}

	c.cancel()

	if h := c.activeHandler(); h != nil {
		return h.Disconnect()
	}

	return nil
}

// acceptRouteClients accepts local clients for a specific route and handles them
func (c *TurnableClient) acceptRouteClients(acceptCh <-chan AcceptedClient, routeIdx byte) {
	for {
		select {
		case <-c.ctx.Done():
			return
		case client, ok := <-acceptCh:
			if !ok {
				return
			}
			go c.handleClient(client, routeIdx)
		}
	}
}

// handleClient opens a tinymux channel for the given route and pipes the local client through it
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
	pipeStreams(local.Stream, channel)
}
