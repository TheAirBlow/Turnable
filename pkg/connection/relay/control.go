package relay

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/signal"
)

// routeControl is the route index of the stream that keeps the client's config current
const routeControl byte = 0xFF

// maxControlFrame is the largest frame on the control stream
const maxControlFrame = 1 << 20

// ConfigCheckEvery is how often the server rechecks the config of a connected user
var ConfigCheckEvery = 15 * time.Second

// writeFrame writes a length-prefixed frame
func writeFrame(w io.Writer, body []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	return err
}

// readFrame reads a length-prefixed frame of at most limit bytes
func readFrame(r io.Reader, limit int) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > uint32(limit) {
		return nil, fmt.Errorf("control frame of %d bytes exceeds the limit", n)
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

// serveControl sends the client its updated config now and whenever it changes, until the session ends.
// The hash the client reported at authorization already tells what it holds, so a stale one is answered
// at once, without waiting for anything on the stream. A client that reported none sends it there instead.
func (D *Handler) serveControl(ctx context.Context, conn io.ReadWriteCloser, s *signal.Session, info *sessionInfo) {
	defer conn.Close()

	last := info.knownHash
	if last == "" {
		known, err := readFrame(conn, 64)
		if err != nil {
			return
		}
		last = string(known)
	}

	ids := routeIDs(info.routes)

	ticker := time.NewTicker(ConfigCheckEvery)
	defer ticker.Stop()
	for {
		update, err := D.serverConfig.BuildClientUpdate(D.serverID, D.provider, info.user.UUID, ids)
		if err != nil {
			if _, rerr := D.recheck(info); rerr != nil {
				D.logger().Info("closing session that lost its access", "user", info.user.UUID, "session", s.ID, "reason", rerr)
				_ = s.Close()
				return
			}
			D.logger().Debug("failed to build client config update", "user", info.user.UUID, "error", err)
		} else if hash, err := update.Hash(); err == nil && hash != last {
			body, err := json.Marshal(update)
			if err != nil || writeFrame(conn, body) != nil {
				return
			}
			D.logger().Info("sent updated config to client", "user", info.user.UUID, "platform", info.platform)
			last = hash
		}

		select {
		case <-ctx.Done():
			return
		case <-s.Done():
			return
		case <-ticker.C:
		}
	}
}

// syncConfig reports the config hash to the server and applies every update it sends back
func (D *Handler) syncConfig(ctx context.Context, cs *clientSession, target *config.ClientTarget) {
	hash, err := target.Update().Hash()
	if err != nil {
		D.logger().Warn("failed to hash client config", "error", err)
		return
	}

	st, err := cs.tr.OpenStream(routeControl)
	if err != nil {
		return
	}
	defer st.Close()
	go func() {
		<-ctx.Done()
		_ = st.Close()
	}()

	if err := writeFrame(st, []byte(hash)); err != nil {
		return
	}
	for {
		body, err := readFrame(st, maxControlFrame)
		if err != nil {
			return
		}

		var update config.ClientUpdate
		if err := json.Unmarshal(body, &update); err != nil {
			D.logger().Warn("failed to parse config update", "error", err)
			continue
		}
		if target, err = D.applyUpdate(target, update); err != nil {
			D.logger().Warn("failed to apply config update from server", "error", err)
			return
		}
		if target == nil {
			return
		}
	}
}

// Retarget replaces the target used by the next reconnect
func (D *Handler) Retarget(target *config.ClientTarget) {
	c := &D.client
	c.mu.Lock()
	c.target = target
	c.retargeted = true
	c.mu.Unlock()
}

// applyUpdate swaps in the target refreshed by an update from the server.
// It returns nil once the session's target was replaced by Retarget, whose config the server's update is not about.
func (D *Handler) applyUpdate(target *config.ClientTarget, update config.ClientUpdate) (*config.ClientTarget, error) {
	c := &D.client
	c.mu.RLock()
	stale := c.target != target
	c.mu.RUnlock()
	if stale {
		return nil, nil
	}

	next, err := target.Updated(update)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.target != target {
		c.mu.Unlock()
		return nil, nil
	}
	c.target = next
	fn := c.liveUpdate
	c.mu.Unlock()
	if fn != nil {
		fn(next)
	}
	D.logger().Info("client config updated by server")
	return next, nil
}
