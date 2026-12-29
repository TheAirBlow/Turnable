package sfu

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
)

// Frame layout and limits of tagged peers
const (
	tagSize       = 4                // Bytes of the tag in front of every datagram
	fromServer    = uint32(1) << 31  // Tag bit set on datagrams sent by the server side
	inboxSize     = 256              // Datagrams buffered for a peer that is not being read
	maxMuxPeers   = 4096             // Peers a server side mux accepts at once
	idleTimeout   = 2 * time.Minute  // Silence after which a server side peer is closed
	idleCheckTime = 10 * time.Second // How often idle peers are looked for
)

// ErrTooLarge is returned when a datagram does not fit the room
var ErrTooLarge = errors.New("packet exceeds the room MTU")

// tagAddr is the informational remote address of a tagged peer
type tagAddr struct{ s string }

// Network returns the address family
func (a tagAddr) Network() string { return "sfu" }

// String returns the address
func (a tagAddr) String() string { return a.s }

// mux splits the shared datagram stream of a room into one peer per tag
type mux struct {
	room   Room
	server bool              // accepts unknown tags as new peers, otherwise only dials them
	owns   func(uint32) bool // tags this mux answers on the server side, all of them when nil
	onNew  func()            // called for every peer an incoming datagram created

	mu     sync.Mutex
	peers  map[uint32]*tagPeer
	accept chan<- peer.Peer // receives peers created by incoming datagrams, server side only
	closed bool
}

// newMux starts demultiplexing a room, accept is nil on the client side
func newMux(room Room, accept chan<- peer.Peer, owns func(uint32) bool, onNew func()) *mux {
	m := &mux{room: room, server: accept != nil, accept: accept, owns: owns, onNew: onNew, peers: map[uint32]*tagPeer{}}
	go m.run()
	go m.expire()
	return m
}

// run delivers incoming datagrams to their peers until the room ends
func (m *mux) run() {
	for {
		var pkt Packet
		select {
		case p, ok := <-m.room.Packets():
			if !ok {
				m.close()
				return
			}
			pkt = p
		case <-m.room.Done():
			m.close()
			return
		}
		if len(pkt.Data) < tagSize {
			continue
		}
		hdr := binary.BigEndian.Uint32(pkt.Data)
		if (hdr&fromServer != 0) == m.server {
			continue
		}
		tag := hdr &^ fromServer

		m.mu.Lock()
		p := m.peers[tag]
		if p == nil && m.server && !m.closed && len(m.peers) < maxMuxPeers && (m.owns == nil || m.owns(tag)) {
			p = m.newPeer(tag)
			select {
			case m.accept <- p:
				if m.onNew != nil {
					m.onNew()
				}
			default:
				delete(m.peers, tag)
				p = nil
			}
		}
		m.mu.Unlock()
		if p != nil {
			p.deliver(pkt.Data[tagSize:])
		}
	}
}

// expire closes server side peers that went silent
func (m *mux) expire() {
	if !m.server {
		return
	}
	t := time.NewTicker(idleCheckTime)
	defer t.Stop()
	for {
		select {
		case <-m.room.Done():
			return
		case <-t.C:
		}
		var idle []*tagPeer
		m.mu.Lock()
		for _, p := range m.peers {
			if time.Since(time.Unix(0, p.seen.Load())) > idleTimeout {
				idle = append(idle, p)
			}
		}
		m.mu.Unlock()
		for _, p := range idle {
			_ = p.Close()
		}
	}
}

// newPeer registers a peer for a tag, mu must be held
func (m *mux) newPeer(tag uint32) *tagPeer {
	p := &tagPeer{m: m, tag: tag, in: make(chan []byte, inboxSize), done: make(chan struct{})}
	p.seen.Store(time.Now().UnixNano())
	hdr := tag
	if m.server {
		hdr |= fromServer
	}
	p.hdr = hdr
	m.peers[tag] = p
	return p
}

// dial creates a peer under a fresh random tag
func (m *mux) dial() (*tagPeer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, peer.ErrClosed
	}
	for {
		var b [tagSize]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		tag := binary.BigEndian.Uint32(b[:]) &^ fromServer
		if _, taken := m.peers[tag]; !taken {
			return m.newPeer(tag), nil
		}
	}
}

// live returns how many peers are open
func (m *mux) live() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.peers)
}

// close closes every peer, the room itself is left to its owner
func (m *mux) close() {
	m.mu.Lock()
	m.closed = true
	peers := make([]*tagPeer, 0, len(m.peers))
	for _, p := range m.peers {
		peers = append(peers, p)
	}
	m.mu.Unlock()
	for _, p := range peers {
		_ = p.Close()
	}
}

// tagPeer is one tagged datagram path inside a room
type tagPeer struct {
	m    *mux
	tag  uint32
	hdr  uint32 // header written in front of outgoing datagrams
	in   chan []byte
	done chan struct{}
	once sync.Once
	seen atomic.Int64 // unix nanos of the last incoming datagram
}

// deliver queues an incoming datagram, dropping it when the peer is not keeping up
func (p *tagPeer) deliver(data []byte) {
	p.seen.Store(time.Now().UnixNano())
	select {
	case p.in <- append([]byte(nil), data...):
	default:
	}
}

// ReadPacket reads the next datagram of this peer
func (p *tagPeer) ReadPacket(b []byte) (int, error) {
	select {
	case data := <-p.in:
		return copy(b, data), nil
	case <-p.done:
		return 0, peer.ErrClosed
	}
}

// WritePacket sends a datagram to the other side of this peer
func (p *tagPeer) WritePacket(b []byte) (int, error) {
	select {
	case <-p.done:
		return 0, peer.ErrClosed
	default:
	}
	if len(b) > p.MTU() {
		return 0, ErrTooLarge
	}
	frame := make([]byte, tagSize+len(b))
	binary.BigEndian.PutUint32(frame, p.hdr)
	copy(frame[tagSize:], b)
	if err := p.m.room.Publish(frame); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Close unregisters the peer
func (p *tagPeer) Close() error {
	p.once.Do(func() {
		close(p.done)
		p.m.mu.Lock()
		delete(p.m.peers, p.tag)
		p.m.mu.Unlock()
	})
	return nil
}

// MTU returns the largest payload accepted by WritePacket
func (p *tagPeer) MTU() int { return p.m.room.MTU() - tagSize }

// Limits returns the limits of the room
func (p *tagPeer) Limits() peer.Limits { return p.m.room.Limits() }

// RemoteAddr returns the informational address of the other side
func (p *tagPeer) RemoteAddr() net.Addr {
	return tagAddr{p.m.room.Link() + "/" + strconv.FormatUint(uint64(p.tag), 16)}
}
