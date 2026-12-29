package sfu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
)

// Open prepares calls with the server and joins them, the returned session hands out one peer per call.
// The server is reached through the buffer call, or through external signaling when that is not possible.
func Open(ctx context.Context, backend Backend, buffer string, req platform.OpenRequest, log *slog.Logger) (platform.Session, error) {
	if log == nil {
		log = slog.Default()
	}

	var answer []byte
	if len(req.External) > 0 {
		answer = req.External
	} else {
		hello, _ := json.Marshal(request{Calls: max(req.Peers, 1)})
		var err error
		if answer, err = negotiate(ctx, backend, buffer, req.Relay, hello, log); err != nil {
			return nil, &platform.ExternalSignalingError{Request: hello, Err: err}
		}
	}

	var resp response
	if err := json.Unmarshal(answer, &resp); err != nil {
		return nil, fmt.Errorf("failed to parse sfu response: %w", err)
	}
	return join(ctx, backend, resp.Links, req.Cloak, log)
}

// negotiate sends the hello to the server through the buffer call and returns its answer
func negotiate(ctx context.Context, backend Backend, buffer string, relay platform.Relay, hello []byte, log *slog.Logger) ([]byte, error) {
	if buffer == "" {
		return nil, errors.New("no buffer call configured")
	}
	if relay == nil {
		return nil, errors.New("no way to relay a handshake")
	}

	room, err := backend.Join(ctx, buffer)
	if err != nil {
		return nil, fmt.Errorf("join buffer call: %w", err)
	}
	defer room.Close()

	m := newMux(room, nil, nil, nil)
	defer m.close()
	p, err := m.dial()
	if err != nil {
		return nil, err
	}

	answer, err := relay(ctx, p, hello)
	if err != nil {
		return nil, fmt.Errorf("buffer call handshake: %w", err)
	}
	log.Debug("sfu buffer call handshake done")
	return answer, nil
}

// clientRoom is a joined call and the peers opened in it
type clientRoom struct {
	room  Room
	mux   *mux
	peers int
}

// session hands out peers through the calls a client joined
type session struct {
	rooms []*clientRoom
	cloak string
	mu    sync.Mutex
}

// join joins every call in parallel and keeps the ones that worked
func join(ctx context.Context, backend Backend, links []string, cloakName string, log *slog.Logger) (platform.Session, error) {
	type result struct {
		room Room
		err  error
	}
	results := make([]result, len(links))
	var wg sync.WaitGroup
	for i, link := range links {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].room, results[i].err = backend.Join(ctx, link)
		}()
	}
	wg.Wait()

	s := &session{cloak: cloakName}
	var errs []error
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		s.rooms = append(s.rooms, &clientRoom{room: r.room, mux: newMux(r.room, nil, nil, nil)})
	}
	if len(s.rooms) == 0 {
		return nil, fmt.Errorf("join calls: %w", errors.Join(append(errs, errors.New("the server assigned no calls"))...))
	}
	if len(errs) > 0 {
		log.Warn("some calls could not be joined", "joined", len(s.rooms), "assigned", len(links), "error", errors.Join(errs...))
	}
	log.Info("platform authorized", "calls", len(s.rooms))
	return s, nil
}

// Dial opens a peer in the call that carries the fewest
func (s *session) Dial(ctx context.Context) (peer.Peer, error) {
	s.mu.Lock()
	var best *clientRoom
	for _, r := range s.rooms {
		select {
		case <-r.room.Done():
			continue
		default:
		}
		if best == nil || r.peers < best.peers {
			best = r
		}
	}
	if best == nil {
		s.mu.Unlock()
		return nil, errors.New("every call has ended")
	}
	best.peers++
	s.mu.Unlock()

	release := func() {
		s.mu.Lock()
		best.peers--
		s.mu.Unlock()
	}
	p, err := best.mux.dial()
	if err != nil {
		release()
		return nil, err
	}
	return platform.Cloak(ctx, s.cloak, cloak.Client, &countedPeer{Peer: p, release: release})
}

// MaxPeers returns the number of joined calls, a call carries one peer of a client
func (s *session) MaxPeers() int { return len(s.rooms) }

// Close leaves every call
func (s *session) Close() error {
	var errs []error
	for _, r := range s.rooms {
		r.mux.close()
		errs = append(errs, r.room.Close())
	}
	return errors.Join(errs...)
}

// countedPeer tells its session when it is closed
type countedPeer struct {
	peer.Peer
	once    sync.Once
	release func()
}

// Close releases the peer's place in its call and closes it
func (p *countedPeer) Close() error {
	p.once.Do(p.release)
	return p.Peer.Close()
}

// PeerMTU returns the payload of a peer riding on a room that carries datagrams of roomMTU bytes
func PeerMTU(roomMTU int) int { return roomMTU - tagSize }
