package turn

import (
	"context"
	"log/slog"
	"strings"
	"sync"

	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
)

// Session hands out peers relayed through a call's TURN servers to a gateway
type Session struct {
	infos     []Info
	gateway   string
	cloak     string
	limits    peer.Limits
	perServer int
	log       *slog.Logger
	onClose   func() error

	mu     sync.Mutex
	counts []int // dials made per TURN server
	next   int
}

// NewSession creates a session over infos, perServer is how many allocations one server holds at once
func NewSession(infos []Info, gateway, cloak string, limits peer.Limits, perServer int, log *slog.Logger, onClose func() error) *Session {
	addrs := make([]string, len(infos))
	for i, info := range infos {
		addrs[i] = info.Address
	}
	log.Info("platform authorized", "turn_servers", strings.Join(addrs, ","))
	return &Session{
		infos:     infos,
		gateway:   gateway,
		cloak:     cloak,
		limits:    limits,
		perServer: perServer,
		log:       log,
		onClose:   onClose,
		counts:    make([]int, len(infos)),
	}
}

// Dial allocates a relay on the TURN server with the fewest allocations
func (s *Session) Dial(ctx context.Context) (peer.Peer, error) {
	s.mu.Lock()
	idx := s.next
	for i := range s.counts {
		if s.counts[i] < s.counts[idx] {
			idx = i
		}
	}
	s.counts[idx]++
	s.next = (idx + 1) % len(s.counts)
	info := s.infos[idx]
	s.mu.Unlock()

	release := func() {
		s.mu.Lock()
		s.counts[idx]--
		s.mu.Unlock()
	}

	p, err := Dial(ctx, info, s.gateway, s.limits, s.log)
	if err != nil {
		release()
		return nil, err
	}
	return platform.Cloak(ctx, s.cloak, cloak.Client, &countedPeer{Peer: p, release: release})
}

// MaxPeers returns how many allocations the TURN servers allow at once
func (s *Session) MaxPeers() int {
	return s.perServer * len(s.infos)
}

// Close runs the close hook, if any
func (s *Session) Close() error {
	if s.onClose == nil {
		return nil
	}
	return s.onClose()
}

// countedPeer releases its TURN server slot when closed
type countedPeer struct {
	peer.Peer
	once    sync.Once
	release func()
}

// Close releases the TURN server slot and closes the peer
func (p *countedPeer) Close() error {
	p.once.Do(p.release)
	return p.Peer.Close()
}
