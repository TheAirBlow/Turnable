package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/theairblow/turnable/pkg/config"
	"net"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/protocol"
)

// connectClientSession establishes the platform, underlay, and tinymux session for the client
func (D *Handler) connectClientSession() error {
	D.reconnectMu.Lock()
	defer D.reconnectMu.Unlock()

	D.stateMu.Lock()
	oldCancel := D.cancel
	oldMuxClient := D.muxClient
	oldPeerConn := D.peerConn
	oldPlatform := D.platform
	oldMpath := D.mpath
	cfg := D.clientConfig
	reconnectCtx := D.reconnectCtx
	connEvents := D.events
	D.cancel = nil
	D.muxClient = nil
	D.peerConn = nil
	D.platform = nil
	D.mpath = nil
	D.stateMu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	if oldMpath != nil {
		_ = oldMpath.mux.Close()
	}
	if oldMuxClient != nil {
		_ = oldMuxClient.Disconnect()
		_ = oldMuxClient.Close()
	}
	if oldPeerConn != nil {
		_ = oldPeerConn.Close()
	}
	if oldPlatform != nil {
		_ = oldPlatform.Close()
	}

	if cfg == nil {
		return errors.New("relay reconnect requires client config")
	}
	if reconnectCtx == nil {
		return errors.New("relay reconnect context is not available")
	}

	platformHandler, err := platform.NewHandler(cfg.Entry)
	if err != nil {
		return err
	}
	platformHandler.SetLogger(D.log)

	success := false
	defer func() {
		if !success {
			_ = platformHandler.Close()
		}
	}()

	platCfg := platformHandler.GetConfig()
	if !platCfg.HasInsecureTURN {
		return fmt.Errorf("platform does not have an insecure TURN server")
	}

	if err := platformHandler.Authorize(); err != nil {
		return err
	}

	if connection.QuitAfterAuth() {
		D.log.Info("quit_after_auth set, quitting...")
		os.Exit(0)
	}

	sessionCtx, sessionCancel := context.WithCancel(reconnectCtx)
	events := platformHandler.WatchEvents(sessionCtx)

	defer func() {
		if !success {
			sessionCancel()
		}
	}()

	// TODO: platform signaling connection not yet necessary, handle this later
	/*if err := platformHandler.Connect(); err != nil {
		_ = platformHandler.Close()
		return err
	}*/

	if !protocol.HandlerExists(cfg.Server.Proto) {
		_ = platformHandler.Disconnect()
		return fmt.Errorf("protocol handler %s not found", cfg.Server.Proto)
	}

	turnInfo := platformHandler.GetTURNInfo()
	if len(turnInfo) == 0 {
		return fmt.Errorf("turn info is empty")
	}

	dest, err := common.ResolveUDPAddr(cfg.Server.Gateway)
	if err != nil {
		_ = platformHandler.Disconnect()
		return fmt.Errorf("invalid relay gateway %q: %w", cfg.Server.Gateway, err)
	}

	go relayWatchPlatform(sessionCtx, events, D.log)

	numPeers := cfg.Entry.Peers()
	if numPeers < 1 {
		numPeers = 1
	}

	maxPeers := platCfg.MaxTURNConnections * len(turnInfo)
	if numPeers > maxPeers {
		D.log.Warn("number of peers requested forcibly limited to maximum", "requested_peers", numPeers, "max_peers", maxPeers)
		numPeers = maxPeers
	}

	fullReconnect := func(reason string) {
		connection.RunReconnectLoop(reconnectCtx, D.log, &D.reconnecting, connEvents, reason, cfg.Server.Fallback.Retries, D.connectClientSession)
	}

	turnServerIdx := 0
	turnConnCount := 0
	var turnMu sync.Mutex

	getTURNInfo := func() protocol.TURNInfo {
		turnMu.Lock()
		defer turnMu.Unlock()

		if turnConnCount >= platCfg.MaxTURNConnections && platCfg.MaxTURNConnections > 0 && len(turnInfo) > 1 {
			turnServerIdx++
			if turnServerIdx >= len(turnInfo) {
				turnServerIdx = 0
			}
			turnConnCount = 0
		}
		turnConnCount++
		return turnInfo[turnServerIdx]
	}

	type connPair struct {
		raw, enc net.Conn
		idx      int
	}

	connectAndEncrypt := func(ctx context.Context, idx int) (raw, enc net.Conn, err error) {
		h, _ := protocol.GetHandler(cfg.Server.Proto)
		h.SetLogger(D.log.With("peer_idx", idx))

		connCtx, connCancel := context.WithTimeout(ctx, 5*time.Second)
		defer connCancel()

		turn := getTURNInfo()
		raw, err = h.Connect(connCtx, dest, turn, true)
		if err != nil {
			return
		}

		_ = raw.SetDeadline(time.Now().Add(relayHandshakeTimeout))

		enc, err = connection.WrapClientEncryptedConn(raw, cfg.Server.PubKey)
		if err != nil {
			_ = raw.Close()
			raw = nil
			return
		}

		_ = raw.SetDeadline(time.Time{})

		return
	}

	if cfg.MpathRoutes() {
		dialRaw := func(ctx context.Context, idx int) (net.Conn, error) {
			h, _ := protocol.GetHandler(cfg.Server.Proto)
			h.SetLogger(D.log.With("peer_idx", idx))
			connCtx, connCancel := context.WithTimeout(ctx, 5*time.Second)
			defer connCancel()
			if cfg.MaskEnabled() {
				connCtx = protocol.WithMasking(connCtx)
			}
			return h.Connect(connCtx, dest, getTURNInfo(), true)
		}
		if err := D.startMpathClient(sessionCtx, cfg, numPeers, dialRaw, fullReconnect); err != nil {
			return err
		}
		D.stateMu.Lock()
		D.cancel = sessionCancel
		D.platform = platformHandler
		D.stateMu.Unlock()
		success = true
		return nil
	}

	pickConn := func(p connPair) net.Conn {
		if cfg.Entry.Encryption == config.EncryptionFull {
			return p.enc
		}
		return p.raw
	}

	var primaryMu sync.Mutex
	var rejected bool
	var primaryReady bool
	var assignedUUID [16]byte
	var uuidReady = make(chan struct{})

	failAuth := func(dialCtx context.Context, err error) {
		if dialCtx.Err() != nil {
			return
		}
		D.log.Error("server rejected authorization, stopping", "error", err)
		connEvents.Fail(fmt.Errorf("%w: %w", connection.ErrFatal, err))
	}

	dialFn := func(dialCtx context.Context, idx int) (net.Conn, error) {
		raw, enc, err := connectAndEncrypt(dialCtx, idx)
		if err != nil {
			if errors.Is(err, protocol.ErrTURNRejected) && dialCtx.Err() == nil {
				D.log.Warn("TURN rejected peer, reconnecting", "peer_idx", idx, "error", err)
				fullReconnect(err.Error())
			}
			return nil, err
		}

	primaryLoop:
		for {
			primaryMu.Lock()
			isPrimary := !primaryReady
			if isPrimary {
				primaryReady = true
			}
			currentReady := uuidReady
			primaryMu.Unlock()

			primaryMu.Lock()
			rej := rejected
			primaryMu.Unlock()
			if rej {
				_ = raw.Close()
				return nil, connection.ErrPeerDone
			}

			if isPrimary {
				_ = raw.SetDeadline(time.Now().Add(relayHandshakeTimeout))
				cfgJson, err := json.Marshal(newAuthRequest(cfg))
				if err != nil {
					_ = raw.Close()
					primaryMu.Lock()
					primaryReady = false
					close(currentReady)
					uuidReady = make(chan struct{})
					primaryMu.Unlock()
					return nil, err
				}

				uuidBytes, hErr := doClientPrimaryHandshake(enc, cfgJson)
				_ = raw.SetDeadline(time.Time{})

				if hErr != nil {
					_ = raw.Close()
					var ackErr *ErrAckRejected
					if errors.As(hErr, &ackErr) {
						failAuth(dialCtx, hErr)
						primaryMu.Lock()
						primaryReady = false
						rejected = true
						close(currentReady)
						uuidReady = make(chan struct{})
						primaryMu.Unlock()
						return nil, connection.ErrPeerDone
					}

					primaryMu.Lock()
					primaryReady = false
					close(currentReady)
					uuidReady = make(chan struct{})
					primaryMu.Unlock()
					return nil, hErr
				}

				primaryMu.Lock()
				assignedUUID = uuidBytes
				D.log.Info("relay session established", "peer_idx", idx, "session_uuid", uuid.UUID(assignedUUID).String())
				close(currentReady)
				primaryMu.Unlock()
				return pickConn(connPair{raw, enc, idx}), nil
			}

			select {
			case <-currentReady:
				primaryMu.Lock()
				ready := primaryReady
				primaryMu.Unlock()
				if ready {
					break primaryLoop
				}
			case <-dialCtx.Done():
				_ = raw.Close()
				return nil, dialCtx.Err()
			}

			primaryMu.Lock()
			rej = rejected
			primaryMu.Unlock()
			if rej {
				_ = raw.Close()
				return nil, connection.ErrPeerDone
			}
		}

		primaryMu.Lock()
		localUUID := assignedUUID
		primaryMu.Unlock()

		_ = raw.SetDeadline(time.Now().Add(relayHandshakeTimeout))
		sErr := doClientSecondaryHandshake(enc, localUUID, cfg.UserUUID)
		_ = raw.SetDeadline(time.Time{})

		if sErr != nil {
			_ = raw.Close()
			var ackErr *ErrAckRejected
			if errors.As(sErr, &ackErr) {
				failAuth(dialCtx, sErr)
				return nil, connection.ErrPeerDone
			}
			return nil, sErr
		}

		return pickConn(connPair{raw, enc, idx}), nil
	}

	peerConn := connection.NewPeerConn(sessionCtx)
	peerConn.SetLogger(D.log)
	go func() {
		select {
		case <-peerConn.AllPeersGone():
			fullReconnect("all peers disconnected")
		case <-sessionCtx.Done():
		}
	}()

	for idx := 0; idx < numPeers; idx++ {
		_ = peerConn.AddPeer(dialFn)
	}

	muxClient, err := connection.NewTinyMuxClient(sessionCtx, peerConn)
	if err != nil {
		_ = peerConn.Close()
		return fmt.Errorf("tinymux setup: %w", err)
	}

	muxClient.SetStallHandler(func() { recoverStalledPeers(sessionCtx, muxClient, fullReconnect) })

	platCfg = platformHandler.GetConfig()
	if platCfg.BandwidthRelay > 0 {
		muxClient.SetRateLimit(platCfg.BandwidthRelay * float64(numPeers))
	}

	go func() {
		select {
		case <-muxClient.Done():
			select {
			case <-sessionCtx.Done():
				return
			default:
				fullReconnect("tinymux session died")
			}
		case <-sessionCtx.Done():
		}
	}()

	sessionUUIDStr := uuid.UUID(assignedUUID).String()
	D.stateMu.Lock()
	D.cancel = sessionCancel
	D.platform = platformHandler
	D.muxClient = muxClient
	D.peerConn = peerConn
	D.sessionUUID = sessionUUIDStr
	D.stateMu.Unlock()
	success = true

	D.log.Info("relay client session started", "peers", numPeers)
	return nil
}

// stallSettleDelay is how long pongs get to return before the session is rebuilt
const stallSettleDelay = 3 * time.Second

// recoverStalledPeers reconnects once the network is back: always if connectivity was lost, otherwise only if the server stays silent
func recoverStalledPeers(ctx context.Context, mux *connection.TinyMuxClient, fullReconnect func(string)) {
	wasOffline, err := common.WaitForConnectivity(ctx)
	if err != nil {
		return
	}
	if wasOffline {
		fullReconnect("network connectivity restored")
		return
	}

	select {
	case <-ctx.Done():
		return
	case <-time.After(stallSettleDelay):
	}

	if mux.Responsive() {
		return
	}

	fullReconnect("relay is silent after the network came back")
}
