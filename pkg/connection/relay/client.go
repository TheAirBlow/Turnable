package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/turn"
	"github.com/theairblow/turnable/pkg/signal"
	"github.com/theairblow/turnable/pkg/transport"
)

// Client timings
const (
	dialTimeout      = 10 * time.Second // limit for one peer dial plus its handshake
	peerReportEvery  = 5 * time.Second  // how often changes in the peer count are reported
	peerCheckEvery   = time.Second      // how often the peer count is topped up
	peerRetryBackoff = 3 * time.Second  // pause after a failed peer dial
	credRenewEvery   = 5 * time.Minute  // least time between renewals of rejected TURN credentials
)

// NoPathsTimeout is how long a session may stay without paths before the client reconnects
var NoPathsTimeout = 15 * time.Second

// clientSession is one live connection to the server
type clientSession struct {
	session *signal.Session
	tr      *transport.Conn
	ctx     context.Context // lives as long as the session
	cancel  context.CancelFunc
	want    int          // peers the session keeps joined
	pending atomic.Int32 // peers being dialed or joined
	retryAt atomic.Int64 // unix nanos before which no new peer is dialed
	emptyAt atomic.Int64 // unix nanos since which the session has no paths, 0 while it has some

	rejected  atomic.Bool // the platform's credentials were rejected and need renewing
	renewedAt time.Time   // last credential renewal, owned by maintainPeers

	platMu   sync.RWMutex
	platform platform.Session // source of new peers, replaced when the session resumes
}

// plat returns the platform session new peers come from
func (c *clientSession) plat() platform.Session {
	c.platMu.RLock()
	defer c.platMu.RUnlock()
	return c.platform
}

// swapPlatform replaces the platform session and closes the old one
func (c *clientSession) swapPlatform(p platform.Session) {
	c.platMu.Lock()
	old := c.platform
	c.platform = p
	c.platMu.Unlock()
	_ = old.Close()
}

// resumable reports whether the session is alive but has lost every path
func (c *clientSession) resumable() bool {
	select {
	case <-c.session.Done():
		return false
	default:
	}
	return c.emptyAt.Load() != 0
}

// close tears the session down
func (c *clientSession) close() {
	c.cancel()
	_ = c.tr.Close()
	_ = c.session.Close()
	_ = c.plat().Close()
}

// Connect connects to the server, reconnecting in the background until it gives up for good
func (D *Handler) Connect(target *config.ClientTarget) (<-chan connection.ConnectEvent, error) {
	if !D.running.CompareAndSwap(false, true) {
		return nil, errors.New("already connected")
	}

	c := &D.client
	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.target, c.ctx, c.cancel = target, ctx, cancel
	c.retargeted = false
	c.events = connection.NewEventStream()
	c.mu.Unlock()

	D.reconnect(connection.ReasonInitialConnect)
	return c.events.Chan(), nil
}

// reconnect rebuilds the session in the background
func (D *Handler) reconnect(reason string) {
	c := &D.client
	c.mu.RLock()
	ctx, events, target := c.ctx, c.events, c.target
	c.mu.RUnlock()
	connection.RunReconnectLoop(ctx, D.logger(), &c.reconnect, events, reason, target.Retries(), D.connectSession)
}

// connectSession replaces the current session with a freshly established one
func (D *Handler) connectSession() error {
	c := &D.client
	c.setup.Lock()
	defer c.setup.Unlock()

	c.mu.Lock()
	old, target, parent, retargeted := c.session, c.target, c.ctx, c.retargeted
	c.retargeted = false
	c.mu.Unlock()
	// A retargeted client starts over, the old session belongs to the replaced config
	if old != nil && !retargeted && old.resumable() {
		err := D.resume(parent, old, target)
		if !errors.Is(err, signal.ErrUnknownSession) {
			return err
		}
		D.logger().Warn("server no longer holds the session, starting a new one", "session", old.session.ID)
	}

	c.mu.Lock()
	c.session = nil
	c.mu.Unlock()
	if old != nil {
		old.close()
	}

	plat, err := D.openPlatform(parent, target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	want := D.peerCount(plat, target)
	dials := dialPeers(ctx, plat, want)

	// The first peer to come up, cloak included, becomes the primary
	p, rest, err := firstPeer(dials, want)
	if err != nil {
		cancel()
		_ = plat.Close()
		return err
	}

	req := newAuthRequest(target)
	if target.Updated != nil {
		if hash, err := target.Update().Hash(); err != nil {
			D.logger().Warn("failed to hash the client config", "error", err)
		} else {
			req.ConfigHash = hash
		}
	}
	auth, _ := json.Marshal(req)

	sess, err := D.handshake(ctx, p, target.Server.PubKey, auth)
	if err != nil {
		cancel()
		closeDials(dials, rest)
		_ = plat.Close()
		return err
	}

	cs := &clientSession{platform: plat, session: sess, tr: transport.New(sess, D.logger()), ctx: ctx, cancel: cancel, want: want}
	cs.pending.Store(int32(rest))
	c.mu.Lock()
	c.session = cs
	c.mu.Unlock()

	// The rest wait for the primary, then join concurrently as they come up
	go D.joinDialed(ctx, cs, dials, rest)
	go D.maintainPeers(ctx, cs, target)
	if target.Updated != nil {
		go D.syncConfig(ctx, cs, target)
	}
	go D.reportPeers(ctx, cs)
	D.logger().Info("first peer connected", "session", sess.ID, "wanted_peers", want)
	return nil
}

// resume joins a fresh platform session's peer to the session that lost all its paths, keeping its streams
func (D *Handler) resume(ctx context.Context, cs *clientSession, target *config.ClientTarget) error {
	plat, err := D.openPlatform(ctx, target)
	if err != nil {
		return err
	}

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	p, err := plat.Dial(dialCtx)
	if err == nil {
		err = D.join(ctx, cs, p)
	}
	if err != nil {
		_ = plat.Close()
		return fmt.Errorf("rejoin session: %w", err)
	}

	cs.swapPlatform(plat)
	cs.emptyAt.Store(0)
	go D.maintainPeers(cs.ctx, cs, target)
	D.logger().Info("session resumed", "session", cs.session.ID)
	return nil
}

// peerCount returns how many peers a target keeps joined, limited by the platform
func (D *Handler) peerCount(plat platform.Session, target *config.ClientTarget) int {
	want := target.Entry.Peers()
	if max := plat.MaxPeers(); max > 0 && want > max {
		D.logger().Warn("number of peers requested forcibly limited to maximum", "requested_peers", want, "max_peers", max)
		want = max
	}
	return max(want, 1)
}

// dialResult is the outcome of one peer dial
type dialResult struct {
	peer peer.Peer
	err  error
}

// dialPeers dials n peers at once and reports each outcome as it completes
func dialPeers(ctx context.Context, plat platform.Session, n int) <-chan dialResult {
	out := make(chan dialResult, n)
	for range n {
		go func() {
			dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()
			p, err := plat.Dial(dialCtx)
			out <- dialResult{p, err}
		}()
	}
	return out
}

// firstPeer returns the first peer that dialed successfully and how many outcomes are still to come, or the last error when all n failed
func firstPeer(dials <-chan dialResult, n int) (peer.Peer, int, error) {
	var err error
	for i := 0; i < n; i++ {
		r := <-dials
		if r.err == nil {
			return r.peer, n - i - 1, nil
		}
		err = fmt.Errorf("dial primary peer: %w", r.err)
	}
	return nil, 0, err
}

// closeDials closes the peers of the next n outcomes, for a session that never came up
func closeDials(dials <-chan dialResult, n int) {
	go func() {
		for range n {
			if r := <-dials; r.peer != nil {
				_ = r.peer.Close()
			}
		}
	}()
}

// joinDialed joins the next n dialed peers to the session, each as soon as it is ready
func (D *Handler) joinDialed(ctx context.Context, cs *clientSession, dials <-chan dialResult, n int) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for range n {
		r := <-dials
		if r.err != nil {
			cs.failed(r.err)
			cs.pending.Add(-1)
			if ctx.Err() == nil {
				D.logger().Warn("failed to add peer", "error", r.err)
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer cs.pending.Add(-1)
			if err := D.join(ctx, cs, r.peer); err != nil && ctx.Err() == nil {
				cs.failed(err)
				D.logger().Warn("failed to add peer", "error", err)
			}
		}()
	}
}

// failed pauses new peer dials for a while and notes rejected credentials
func (c *clientSession) failed(err error) {
	if errors.Is(err, turn.ErrRejected) {
		c.rejected.Store(true)
	}
	c.retryAt.Store(time.Now().Add(peerRetryBackoff).UnixNano())
}

// openPlatform authorizes with the platform, falling back to external signaling when needed
func (D *Handler) openPlatform(ctx context.Context, target *config.ClientTarget) (platform.Session, error) {
	handler, err := platform.NewHandler(target.Entry)
	if err != nil {
		return nil, err
	}
	handler.SetLogger(D.logger())

	plat, err := D.openAuthorized(ctx, handler, target)
	if err == nil && connection.QuitAfterAuth() {
		D.logger().Info("quit_after_auth set, disconnecting")
		_ = plat.Close()
		return nil, connection.ErrQuitAfterAuth
	}
	return plat, err
}

// openAuthorized opens the platform session, relaying its handshake through the server when it needs external signaling
func (D *Handler) openAuthorized(ctx context.Context, handler platform.Handler, target *config.ClientTarget) (platform.Session, error) {
	req := platform.OpenRequest{
		Gateway: target.Server.Gateway,
		Cloak:   target.Server.Cloak,
		Peers:   target.Entry.Peers(),
		Relay:   D.relay(target, target.EntryID),
	}
	plat, err := handler.Open(ctx, req)
	var ext *platform.ExternalSignalingError
	if !errors.As(err, &ext) {
		return plat, err
	}

	D.logger().Info("platform needs external signaling", "platform", target.EntryID, "reason", ext.Err)
	if req.External, err = D.externalSignaling(ctx, target, ext.Request); err != nil {
		return nil, fmt.Errorf("external signaling: %w", err)
	}
	return handler.Open(ctx, req)
}

// externalSignaling sends a platform's handshake through the server's other platforms until one answers, signaling_only ones first
func (D *Handler) externalSignaling(ctx context.Context, target *config.ClientTarget, request []byte) ([]byte, error) {
	body, _ := json.Marshal(extSignalRequest{Platform: target.EntryID, Request: request})
	errs := []error{errors.New("the server has no other platform to relay through")}

	for _, entryID := range target.Server.SignalingOrder(target.EntryID) {
		entry, _ := target.Server.Platforms.Get(entryID)

		resp, err := func() ([]byte, error) {
			handler, err := platform.NewHandler(entry)
			if err != nil {
				return nil, err
			}
			handler.SetLogger(D.logger())
			plat, err := handler.Open(ctx, platform.OpenRequest{Gateway: target.Server.Gateway, Cloak: target.Server.Cloak, Peers: 1, Relay: D.relay(target, entryID)})
			if err != nil {
				return nil, err
			}
			defer plat.Close()

			auth, _ := json.Marshal(authRequest{UserUUID: target.UserUUID, Platform: entryID, Purpose: purposeSignaling})
			sess, err := D.dialSession(ctx, plat, target.Server.PubKey, auth)
			if err != nil {
				return nil, err
			}
			defer sess.Close()

			reqCtx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()
			return sess.Request(reqCtx, sess.Links()[0], signal.NSExtSignal, extSignalRelay, body)
		}()
		if err == nil {
			return resp, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", entryID, err))
	}
	return nil, errors.Join(errs[1:]...)
}

// relay returns what a platform uses to reach the server over a raw peer of its own, the handshake runs over the peer
func (D *Handler) relay(target *config.ClientTarget, entryID string) platform.Relay {
	return func(ctx context.Context, p peer.Peer, request []byte) ([]byte, error) {
		p, err := platform.Cloak(ctx, target.Server.Cloak, cloak.Client, p)
		if err != nil {
			return nil, err
		}
		auth, _ := json.Marshal(authRequest{UserUUID: target.UserUUID, Platform: entryID, Purpose: purposeSignaling})
		sess, err := D.handshake(ctx, p, target.Server.PubKey, auth)
		if err != nil {
			return nil, err
		}
		defer sess.Close()

		body, _ := json.Marshal(extSignalRequest{Platform: entryID, Request: request})
		reqCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		return sess.Request(reqCtx, sess.Links()[0], signal.NSExtSignal, extSignalRelay, body)
	}
}

// dialSession opens a primary peer and performs the handshake over it
func (D *Handler) dialSession(ctx context.Context, plat platform.Session, pubKey string, auth []byte) (*signal.Session, error) {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	p, err := plat.Dial(dialCtx)
	if err != nil {
		return nil, fmt.Errorf("dial primary peer: %w", err)
	}
	sess, err := D.handshake(ctx, p, pubKey, auth)
	return sess, err
}

// handshake performs the session handshake and authorization over an already dialed primary peer
func (D *Handler) handshake(ctx context.Context, p peer.Peer, pubKey string, auth []byte) (*signal.Session, error) {
	hsCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	sess, _, err := signal.Dial(hsCtx, p, pubKey, auth, D.logger())
	var rejected *signal.RejectedError
	if errors.As(err, &rejected) {
		return nil, fmt.Errorf("%w: %s", connection.ErrFatal, rejected.Msg)
	}
	return sess, err
}

// OnLiveUpdate sets the function called with every target applied from a server update
func (D *Handler) OnLiveUpdate(fn func(*config.ClientTarget)) {
	c := &D.client
	c.mu.Lock()
	c.liveUpdate = fn
	c.mu.Unlock()
}

// notifyLiveUpdate tells the engine about a target the server updated while connected
func (D *Handler) notifyLiveUpdate(target *config.ClientTarget) {
	c := &D.client
	c.mu.RLock()
	fn := c.liveUpdate
	c.mu.RUnlock()
	if fn != nil {
		fn(target)
	}
}

// maintainPeers keeps the configured number of peers joined and rebuilds a dead session
func (D *Handler) maintainPeers(ctx context.Context, cs *clientSession, target *config.ClientTarget) {
	ticker := time.NewTicker(peerCheckEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cs.session.Done():
			D.reconnect("session closed by server")
			return
		case <-ticker.C:
		}

		paths := cs.tr.Paths()
		if paths == 0 {
			cs.emptyAt.CompareAndSwap(0, time.Now().UnixNano())
			if time.Since(time.Unix(0, cs.emptyAt.Load())) > NoPathsTimeout {
				D.reconnect("every peer connection died")
				return
			}
		} else {
			cs.emptyAt.Store(0)
		}

		if cs.rejected.Load() && time.Since(cs.renewedAt) >= credRenewEvery {
			cs.rejected.Store(false)
			cs.renewedAt = time.Now()
			go D.renewPlatform(ctx, cs, target)
		}

		if time.Now().UnixNano() < cs.retryAt.Load() {
			continue
		}
		for need := cs.want - paths - int(cs.pending.Load()); need > 0; need-- {
			cs.pending.Add(1)
			go func() {
				defer cs.pending.Add(-1)
				if err := D.joinPeer(ctx, cs); err != nil && ctx.Err() == nil {
					cs.failed(err)
					D.logger().Warn("failed to add peer", "error", err)
				}
			}()
		}
	}
}

// renewPlatform authorizes again so new peers use fresh credentials, keeping the session and its peers
func (D *Handler) renewPlatform(ctx context.Context, cs *clientSession, target *config.ClientTarget) {
	D.logger().Info("turn credentials rejected, authorizing again")
	plat, err := D.openPlatform(ctx, target)
	if err != nil {
		if ctx.Err() == nil {
			D.logger().Warn("failed to renew turn credentials", "error", err)
		}
		return
	}
	if ctx.Err() != nil {
		_ = plat.Close()
		return
	}
	cs.swapPlatform(plat)
	cs.retryAt.Store(0)
}

// reportPeers logs changes in the active peer count every peerReportEvery, or at once when it is full again or dropped by a quarter of the wanted peers or more
func (D *Handler) reportPeers(ctx context.Context, cs *clientSession) {
	ticker := time.NewTicker(peerCheckEvery)
	defer ticker.Stop()
	dip := (cs.want + 3) / 4 // a quarter of the wanted peers, rounded up
	last := 1                // the primary peer is already reported as connected
	lastReport := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cs.session.Done():
			return
		case <-ticker.C:
		}

		n := cs.tr.Paths()
		if n == last {
			continue
		}
		drop := last-n >= dip
		if n != cs.want && !drop && time.Since(lastReport) < peerReportEvery {
			continue
		}
		level := slog.LevelInfo
		if drop || n == 0 {
			level = slog.LevelWarn
		}
		D.logger().Log(ctx, level, "active peers changed", "from", last, "to", n, "wanted", cs.want)
		last, lastReport = n, time.Now()
	}
}

// joinPeer dials one more peer and joins it to the session
func (D *Handler) joinPeer(ctx context.Context, cs *clientSession) error {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	p, err := cs.plat().Dial(dialCtx)
	if err != nil {
		return err
	}
	return D.join(ctx, cs, p)
}

// join attaches a dialed peer to the session as a secondary link
func (D *Handler) join(ctx context.Context, cs *clientSession, p peer.Peer) error {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	_, err := cs.session.Join(ctx, p)
	return err
}

// OpenChannel opens a stream for a TCP route or a datagram channel for a UDP route
func (D *Handler) OpenChannel(routeIdx byte) (net.Conn, error) {
	c := &D.client
	c.mu.RLock()
	cs, target := c.session, c.target
	c.mu.RUnlock()
	if cs == nil {
		return nil, connection.ErrReconnecting
	}
	if int(routeIdx) >= len(target.Routes) {
		return nil, fmt.Errorf("route index %d out of range", routeIdx)
	}
	if target.Routes[routeIdx].Socket == "udp" {
		return cs.tr.OpenDatagram(routeIdx)
	}
	return cs.tr.OpenStream(routeIdx)
}

// Disconnect gracefully closes the session and stops reconnecting
func (D *Handler) Disconnect() error {
	return D.Close()
}

// Close stops reconnecting and tears down the current session
func (D *Handler) Close() error {
	if !D.running.CompareAndSwap(true, false) {
		return nil
	}
	c := &D.client
	c.mu.Lock()
	cs := c.session
	c.session = nil
	if c.cancel != nil {
		c.cancel()
	}
	events := c.events
	c.mu.Unlock()
	if cs != nil {
		cs.close()
	}
	if events != nil {
		events.Close()
	}
	return nil
}
