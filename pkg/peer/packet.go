package peer

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// packetPeer is a peer over a PacketConn that talks to a single remote address
type packetPeer struct {
	conn   net.PacketConn
	remote net.Addr
	mtu    int
	limits Limits
	once   sync.Once
}

// NewPacketPeer wraps a PacketConn as a peer exchanging packets with remote only
func NewPacketPeer(conn net.PacketConn, remote net.Addr, mtu int, limits Limits) Peer {
	return &packetPeer{conn: conn, remote: remote, mtu: mtu, limits: limits}
}

// ReadPacket reads the next packet sent by the remote address
func (p *packetPeer) ReadPacket(b []byte) (int, error) {
	for {
		n, from, err := p.conn.ReadFrom(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0, ErrClosed
			}
			return 0, err
		}
		if from.String() == p.remote.String() {
			return n, nil
		}
	}
}

// WritePacket sends a packet to the remote address
func (p *packetPeer) WritePacket(b []byte) (int, error) {
	return p.conn.WriteTo(b, p.remote)
}

// Close closes the underlying PacketConn
func (p *packetPeer) Close() error {
	var err error
	p.once.Do(func() { err = p.conn.Close() })
	return err
}

// MTU returns the peer MTU
func (p *packetPeer) MTU() int { return p.mtu }

// Limits returns the peer limits
func (p *packetPeer) Limits() Limits { return p.limits }

// RemoteAddr returns the remote address
func (p *packetPeer) RemoteAddr() net.Addr { return p.remote }

// hubIdleTimeout closes hub peers that went silent
const hubIdleTimeout = 2 * time.Minute

// UDPHub is the server's single packet endpoint, splitting one socket into a peer per remote address
type UDPHub struct {
	conn    net.PacketConn // nil when the hub only carries injected peers
	udpConn *net.UDPConn   // non-nil when conn provides per-packet local address info
	mtu     int
	peers   map[string]*hubPeer
	mu      sync.Mutex

	accept chan Peer
	done   chan struct{}
	once   sync.Once
}

// NewUDPHub creates a hub, reading from conn when it is not nil
func NewUDPHub(conn net.PacketConn, mtu int) *UDPHub {
	h := &UDPHub{
		conn:   conn,
		mtu:    mtu,
		peers:  map[string]*hubPeer{},
		accept: make(chan Peer, 64),
		done:   make(chan struct{}),
	}
	if udpConn, ok := conn.(*net.UDPConn); ok && enablePktInfo(udpConn) {
		h.udpConn = udpConn
	}
	if conn != nil {
		go h.readLoop()
	}
	return h
}

// Accept returns peers as they first send a packet or are injected
func (h *UDPHub) Accept() <-chan Peer { return h.accept }

// Inject hands a peer obtained by other means, such as a platform, to the hub's consumers
func (h *UDPHub) Inject(p Peer) error {
	select {
	case h.accept <- p:
		return nil
	case <-h.done:
		return ErrClosed
	}
}

// Close closes the socket and every peer
func (h *UDPHub) Close() error {
	h.once.Do(func() { close(h.done) })
	h.mu.Lock()
	peers := h.peers
	h.peers = map[string]*hubPeer{}
	h.mu.Unlock()
	for _, p := range peers {
		p.closeLocal()
	}
	if h.conn != nil {
		return h.conn.Close()
	}
	return nil
}

// readLoop routes packets from the shared socket to the peer of their source address
func (h *UDPHub) readLoop() {
	buf := make([]byte, 65536)
	var oobBuf []byte
	if h.udpConn != nil {
		oobBuf = make([]byte, 128)
	}
	for {
		var (
			n       int
			from    net.Addr
			err     error
			info    pktInfo
			hasInfo bool
		)
		if h.udpConn != nil {
			var oobn int
			n, oobn, _, from, err = h.udpConn.ReadMsgUDP(buf, oobBuf)
			if err == nil && oobn > 0 {
				info, hasInfo = parsePktInfo(oobBuf[:oobn])
			}
		} else {
			n, from, err = h.conn.ReadFrom(buf)
		}
		if err != nil {
			select {
			case <-h.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		key := from.String()
		h.mu.Lock()
		p := h.peers[key]
		fresh := p == nil
		if fresh {
			p = &hubPeer{hub: h, key: key, remote: from, inbox: make(chan []byte, 1024), closed: make(chan struct{})}
			p.idle = time.AfterFunc(hubIdleTimeout, func() { _ = p.Close() })
			h.peers[key] = p
		}
		h.mu.Unlock()

		if hasInfo && (fresh || info != p.lastInfo) {
			p.lastInfo = info
			if oob := buildPktInfoOOB(info); len(oob) > 0 {
				p.oob.Store(&oob)
			}
		}

		p.idle.Reset(hubIdleTimeout)
		select {
		case p.inbox <- append([]byte(nil), buf[:n]...):
		default:
		}
		if fresh {
			select {
			case h.accept <- p:
			default:
				_ = p.Close()
			}
		}
	}
}

// hubPeer is the peer of one remote address on a hub's socket
type hubPeer struct {
	hub      *UDPHub
	key      string
	remote   net.Addr
	lastInfo pktInfo
	oob      atomic.Pointer[[]byte]
	inbox    chan []byte
	idle     *time.Timer
	closed   chan struct{}
	once     sync.Once
}

// ReadPacket reads the next packet from the remote address
func (p *hubPeer) ReadPacket(b []byte) (int, error) {
	select {
	case pkt := <-p.inbox:
		return copy(b, pkt), nil
	case <-p.closed:
		return 0, ErrClosed
	}
}

// WritePacket sends a packet through the shared socket
func (p *hubPeer) WritePacket(b []byte) (int, error) {
	select {
	case <-p.closed:
		return 0, ErrClosed
	default:
	}
	if p.hub.udpConn != nil {
		if oob := p.oob.Load(); oob != nil {
			if udpAddr, ok := p.remote.(*net.UDPAddr); ok {
				n, _, err := p.hub.udpConn.WriteMsgUDP(b, *oob, udpAddr)
				return n, err
			}
		}
	}
	return p.hub.conn.WriteTo(b, p.remote)
}

// Close forgets the peer, a later packet from the same address starts a new one
func (p *hubPeer) Close() error {
	p.hub.mu.Lock()
	if p.hub.peers[p.key] == p {
		delete(p.hub.peers, p.key)
	}
	p.hub.mu.Unlock()
	p.closeLocal()
	return nil
}

// closeLocal closes the peer without touching the hub
func (p *hubPeer) closeLocal() {
	p.once.Do(func() {
		p.idle.Stop()
		close(p.closed)
	})
}

// MTU returns the hub MTU
func (p *hubPeer) MTU() int { return p.hub.mtu }

// Limits returns no limits
func (p *hubPeer) Limits() Limits { return Limits{} }

// RemoteAddr returns the remote address
func (p *hubPeer) RemoteAddr() net.Addr { return p.remote }
