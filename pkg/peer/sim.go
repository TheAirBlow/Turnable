package peer

import (
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

// LinkProfile describes the impairments of one simulated link direction
type LinkProfile struct {
	Delay     time.Duration // Base one-way delay
	Jitter    time.Duration // Uniform random extra delay in [0, Jitter), which also causes reordering
	Loss      float64       // Packet loss probability in [0, 1]
	Bandwidth float64       // Rate cap in bytes/sec, 0 for unlimited
	QueueSize int           // Packets in flight before tail drop, 1024 when 0
	MTU       int           // Max packet size, 1400 when 0
}

// simAddr is the net.Addr of a simulated peer
type simAddr string

// Network returns "sim"
func (a simAddr) Network() string { return "sim" }

// String returns the peer name
func (a simAddr) String() string { return string(a) }

// simPeer is one end of an in-process impaired link
type simPeer struct {
	name    string
	out     LinkProfile
	remote  *simPeer
	rng     *rand.Rand
	inbox   chan []byte
	mu      sync.Mutex
	nextTx  time.Time // when the rate-limited sender is next free
	pending int
	closed  chan struct{}
	once    sync.Once
}

// NewSimPair creates two connected peers whose directions are impaired by a→b and b→a profiles
func NewSimPair(name string, ab, ba LinkProfile, seed uint64) (Peer, Peer) {
	a := newSimPeer(name+"/a", ab, seed)
	b := newSimPeer(name+"/b", ba, seed+1)
	a.remote, b.remote = b, a
	return a, b
}

// newSimPeer creates one end of a simulated link
func newSimPeer(name string, out LinkProfile, seed uint64) *simPeer {
	if out.QueueSize == 0 {
		out.QueueSize = 1024
	}
	if out.MTU == 0 {
		out.MTU = 1400
	}
	return &simPeer{
		name:   name,
		out:    out,
		rng:    rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)),
		inbox:  make(chan []byte, out.QueueSize),
		closed: make(chan struct{}),
	}
}

// ReadPacket reads one delivered packet
func (s *simPeer) ReadPacket(p []byte) (int, error) {
	select {
	case pkt := <-s.inbox:
		return copy(p, pkt), nil
	case <-s.closed:
		return 0, ErrClosed
	}
}

// WritePacket schedules delivery of a packet according to the link profile
func (s *simPeer) WritePacket(p []byte) (int, error) {
	select {
	case <-s.closed:
		return 0, ErrClosed
	default:
	}
	if len(p) > s.out.MTU {
		return len(p), nil
	}

	s.mu.Lock()
	if s.pending >= s.out.QueueSize || s.rng.Float64() < s.out.Loss {
		s.mu.Unlock()
		return len(p), nil
	}

	now := time.Now()
	depart := now
	if s.out.Bandwidth > 0 {
		if s.nextTx.After(now) {
			depart = s.nextTx
		}
		s.nextTx = depart.Add(time.Duration(float64(len(p)) / s.out.Bandwidth * float64(time.Second)))
	}
	delay := depart.Sub(now) + s.out.Delay
	if s.out.Jitter > 0 {
		delay += time.Duration(s.rng.Int64N(int64(s.out.Jitter)))
	}
	s.pending++
	s.mu.Unlock()

	pkt := append([]byte(nil), p...)
	time.AfterFunc(delay, func() {
		s.mu.Lock()
		s.pending--
		s.mu.Unlock()
		select {
		case s.remote.inbox <- pkt:
		default:
		}
	})
	return len(p), nil
}

// Close closes both ends of the link
func (s *simPeer) Close() error {
	s.once.Do(func() { close(s.closed) })
	s.remote.once.Do(func() { close(s.remote.closed) })
	return nil
}

// MTU returns the outgoing link MTU
func (s *simPeer) MTU() int { return s.out.MTU }

// Limits returns the outgoing link bandwidth
func (s *simPeer) Limits() Limits { return Limits{Bandwidth: s.out.Bandwidth} }

// RemoteAddr returns the other end
func (s *simPeer) RemoteAddr() net.Addr { return simAddr(s.remote.name) }
