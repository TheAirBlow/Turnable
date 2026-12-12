package signal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
)

// Server-side timeouts
const (
	authTimeout = 30 * time.Second // an unauthorized session is dropped after this

	maxPendingSessions = 1024 // sessions waiting for authorization at once, further ones are refused
	maxKeyAttempts     = 16   // distinct key packets one peer may send before it is dropped

	// DefaultGrace is how long a server session without links waits for a client to rejoin
	DefaultGrace = time.Minute
)

// clientPeer reads a peer on the client side through the key exchange and on into the session
type clientPeer struct {
	p      peer.Peer
	hellos chan []byte
	sess   atomic.Pointer[Session]
	link   atomic.Pointer[Link]
}

// startClientPeer starts the one reader of a peer, since peer reads cannot be cancelled
func startClientPeer(p peer.Peer) *clientPeer {
	c := &clientPeer{p: p, hellos: make(chan []byte, 1)}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := p.ReadPacket(buf)
			if err != nil {
				if s, l := c.sess.Load(), c.link.Load(); s != nil && l != nil {
					s.removeLink(l)
				}
				return
			}
			if s, l := c.sess.Load(), c.link.Load(); s != nil && l != nil {
				s.receive(l, buf[:n])
				continue
			}
			h, err := parseHeader(buf[:n])
			if err != nil || h.sessionID != 0 || n < headerSize+1 || buf[headerSize] != kindHello {
				continue
			}
			select {
			case c.hellos <- append([]byte(nil), buf[headerSize+1:n]...):
			default:
			}
		}
	}()
	return c
}

// keyExchange runs probe, hello and key over the peer, then keeps resending the key until stop is called
func (c *clientPeer) keyExchange(ctx context.Context, pubKey *mlkem.EncapsulationKey768) (sharedKey []byte, stop func(), err error) {
	probe := appendPreKey(nil, kindProbe, nil)
	t := time.NewTicker(requestRetry)
	defer t.Stop()

	var nonce [helloNonceSize]byte
	for done := false; !done; {
		if _, err := c.p.WritePacket(probe); err != nil {
			return nil, nil, err
		}
		select {
		case body := <-c.hellos:
			if nonce, err = parseHello(body); err != nil {
				return nil, nil, err
			}
			done = true
		case <-ctx.Done():
			return nil, nil, fmt.Errorf("waiting for server hello: %w", ctx.Err())
		case <-t.C:
		}
	}

	sharedKey, ciphertext := pubKey.Encapsulate()
	keyPkt := appendPreKey(nil, kindKey, append(nonce[:], ciphertext...))
	if _, err := c.p.WritePacket(keyPkt); err != nil {
		return nil, nil, err
	}
	keyCtx, stopKey := context.WithCancel(ctx)
	go func() {
		for {
			select {
			case <-keyCtx.Done():
				return
			case <-time.After(requestRetry):
			}
			_, _ = c.p.WritePacket(keyPkt)
		}
	}()
	return sharedKey, stopKey, nil
}

// Dial sets up an encrypted channel over a fresh peer, then authorizes over it, the peer becomes the primary link
func Dial(ctx context.Context, p peer.Peer, serverPubKey string, auth []byte, log *slog.Logger) (*Session, []byte, error) {
	if log == nil {
		log = slog.Default()
	}
	pubBytes, err := base64.StdEncoding.DecodeString(serverPubKey)
	if err != nil {
		return nil, nil, fmt.Errorf("decode server public key: %w", err)
	}
	pubKey, err := mlkem.NewEncapsulationKey768(pubBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid server public key: %w", err)
	}

	c := startClientPeer(p)
	fail := func(err error) (*Session, []byte, error) {
		_ = p.Close()
		return nil, nil, err
	}

	sharedKey, stopKey, err := c.keyExchange(ctx, pubKey)
	if err != nil {
		return fail(err)
	}
	defer stopKey()

	ch, err := newChannel(sharedKey, true)
	if err != nil {
		return fail(err)
	}
	s := newSession(sharedKey, ch, true, log)
	s.pub = pubKey
	l, err := s.addLink(p, ch, true)
	if err != nil {
		return fail(err)
	}
	c.sess.Store(s)
	c.link.Store(l)

	resp, err := s.Request(ctx, l, NSCore, coreAuth, auth)
	if err != nil {
		s.closeLocal()
		return nil, nil, err
	}
	if err := s.announceLimit(ctx, l); err != nil {
		s.closeLocal()
		return nil, nil, err
	}
	return s, resp, nil
}

// Join sets up an encrypted channel over another peer, then attaches it to the established session as a secondary link.
// It fails with ErrUnknownSession when the server no longer holds the session.
func (s *Session) Join(ctx context.Context, p peer.Peer) (*Link, error) {
	fail := func(err error) (*Link, error) {
		_ = p.Close()
		return nil, err
	}

	c := startClientPeer(p)
	sharedKey, stopKey, err := c.keyExchange(ctx, s.pub)
	if err != nil {
		return fail(err)
	}
	defer stopKey()

	ch, err := newChannel(sharedKey, true)
	if err != nil {
		return fail(err)
	}
	l, err := s.addLink(p, ch, false)
	if err != nil {
		return fail(err)
	}
	c.sess.Store(s)
	c.link.Store(l)

	body := binary.BigEndian.AppendUint64(nil, s.ID)
	body = append(body, resumeProof(s.secret, ch.id)...)
	if _, err := s.Request(ctx, l, NSCore, coreResume, body); err != nil {
		s.removeLink(l)
		var rej *RejectedError
		if errors.As(err, &rej) && rej.Msg == ErrUnknownSession.Error() {
			return nil, ErrUnknownSession
		}
		return nil, err
	}
	if err := s.announceLimit(ctx, l); err != nil {
		s.removeLink(l)
		return nil, err
	}
	return l, nil
}

// AuthFunc authorizes a client from its auth payload, returning the response sent back to it
type AuthFunc func(s *Session, l *Link, body []byte) ([]byte, error)

// Hub accepts peers on the server side and groups them into sessions by session ID
type Hub struct {
	priv *mlkem.DecapsulationKey768
	auth AuthFunc
	log  *slog.Logger

	grace time.Duration // how long a session without links is kept

	mu       sync.Mutex
	sessions map[uint64]*Session
	pending  int // sessions that are not authorized yet
	accepted chan *Session
	closed   chan struct{}
	once     sync.Once
}

// NewHub creates a hub using the server's private key and authorization callback
func NewHub(serverPrivKey string, auth AuthFunc, log *slog.Logger) (*Hub, error) {
	if log == nil {
		log = slog.Default()
	}
	privBytes, err := base64.StdEncoding.DecodeString(serverPrivKey)
	if err != nil {
		return nil, fmt.Errorf("decode server private key: %w", err)
	}
	priv, err := mlkem.NewDecapsulationKey768(privBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid server private key: %w", err)
	}
	return &Hub{
		priv:     priv,
		auth:     auth,
		log:      log,
		grace:    DefaultGrace,
		sessions: map[uint64]*Session{},
		accepted: make(chan *Session, 16),
		closed:   make(chan struct{}),
	}, nil
}

// SetGrace sets how long sessions created from now on wait for a client to rejoin once they have no links
func (h *Hub) SetGrace(d time.Duration) {
	h.mu.Lock()
	h.grace = d
	h.mu.Unlock()
}

// Accepted emits sessions once their client is authorized
func (h *Hub) Accepted() <-chan *Session { return h.accepted }

// Close closes every session of the hub
func (h *Hub) Close() error {
	h.once.Do(func() { close(h.closed) })
	h.mu.Lock()
	sessions := make([]*Session, 0, len(h.sessions))
	for _, s := range h.sessions {
		sessions = append(sessions, s)
	}
	h.mu.Unlock()
	for _, s := range sessions {
		_ = s.Close()
	}
	return nil
}

// Serve handles one incoming peer until it is attached to a session or closes
func (h *Hub) Serve(p peer.Peer) {
	var nonce [helloNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = p.Close()
		return
	}

	var ch *channel
	var sharedKey []byte
	var lastKey []byte
	keyAttempts := 0
	var s *Session
	var l *Link
	buf := make([]byte, 65536)
	for {
		n, err := p.ReadPacket(buf)
		if err != nil {
			if s != nil && l != nil {
				s.removeLink(l)
			} else {
				_ = p.Close()
			}
			return
		}
		pkt := buf[:n]
		if l != nil {
			s.receive(l, pkt)
			continue
		}

		hdr, err := parseHeader(pkt)
		if err != nil {
			continue
		}
		if hdr.sessionID == 0 {
			// the client resends its key packet until it hears back, only a new one costs a decapsulation
			if len(pkt) > headerSize && pkt[headerSize] == kindKey {
				body := pkt[headerSize+1:]
				if bytes.Equal(body, lastKey) {
					continue
				}
				if keyAttempts++; keyAttempts > maxKeyAttempts {
					_ = p.Close()
					return
				}
				lastKey = append(lastKey[:0], body...)
			}
			if c, key := h.preKey(p, pkt, nonce); c != nil && (ch == nil || ch.id != c.id) {
				ch, sharedKey = c, key
			}
			continue
		}
		if ch != nil && hdr.sessionID == ch.id {
			s, l = h.handshake(p, ch, sharedKey, hdr, pkt)
		}
	}
}

// preKey answers probes and turns a valid key packet into the peer's channel with its shared key
func (h *Hub) preKey(p peer.Peer, pkt []byte, nonce [helloNonceSize]byte) (*channel, []byte) {
	if len(pkt) < headerSize+1 {
		return nil, nil
	}
	body := pkt[headerSize+1:]
	switch pkt[headerSize] {
	case kindProbe:
		_, _ = p.WritePacket(appendPreKey(nil, kindHello, helloBody(nonce)))
	case kindKey:
		if len(body) != helloNonceSize+mlkem.CiphertextSize768 || [helloNonceSize]byte(body[:helloNonceSize]) != nonce {
			return nil, nil
		}
		sharedKey, err := h.priv.Decapsulate(body[helloNonceSize:])
		if err != nil {
			return nil, nil
		}
		ch, err := newChannel(sharedKey, false)
		if err != nil {
			return nil, nil
		}
		return ch, sharedKey
	}
	return nil, nil
}

// handshake attaches a peer to a new or an existing session from the first request it sends over its channel
func (h *Hub) handshake(p peer.Peer, ch *channel, sharedKey []byte, hdr header, pkt []byte) (*Session, *Link) {
	ns, id, payload, ok := ch.open(hdr, pkt)
	if !ok || ns != NSCore || len(payload) < 4 {
		return nil, nil
	}

	var s *Session
	var l *Link
	var err error
	switch id {
	case coreAuth:
		if s = h.session(ch, sharedKey); s == nil {
			return nil, nil
		}
		l, err = s.addLink(p, ch, true)
	case coreResume:
		if s, err = h.resumable(ch, payload[4:]); err != nil {
			reply := binary.BigEndian.AppendUint32(nil, binary.BigEndian.Uint32(payload))
			reply = append(append(reply, 1), err.Error()...)
			_, _ = p.WritePacket(ch.seal(NSCore, id|responseFlag, reply))
			return nil, nil
		}
		l, err = s.addLink(p, ch, false)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, nil
	}
	s.dispatch(l, ns, id, payload)
	return s, l
}

// resumable returns the session a resume request names when its proof holds
func (h *Hub) resumable(ch *channel, body []byte) (*Session, error) {
	if len(body) != 8+sha256.Size {
		return nil, errors.New("malformed resume request")
	}
	h.mu.Lock()
	s := h.sessions[binary.BigEndian.Uint64(body)]
	h.mu.Unlock()
	if s == nil {
		return nil, ErrUnknownSession
	}
	if !hmac.Equal(body[8:], resumeProof(s.secret, ch.id)) {
		return nil, errors.New("bad resume proof")
	}
	return s, nil
}

// session returns the session of a first channel, creating it on first sight
func (h *Hub) session(ch *channel, sharedKey []byte) *Session {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.sessions[ch.id]; ok {
		return s
	}

	if h.pending >= maxPendingSessions {
		h.log.Warn("too many sessions waiting for authorization, refusing one")
		return nil
	}
	h.pending++

	id := ch.id
	s := newSession(sharedKey, ch, false, h.log)
	s.linger = h.grace
	release := sync.OnceFunc(func() {
		h.mu.Lock()
		h.pending--
		h.mu.Unlock()
	})
	s.onClose = func() {
		release()
		h.mu.Lock()
		delete(h.sessions, id)
		h.mu.Unlock()
	}

	var authed atomic.Bool
	s.HandleRequest(NSCore, coreAuth, func(l *Link, body []byte) ([]byte, error) {
		resp, err := h.auth(s, l, body)
		if err != nil {
			h.log.Warn("client rejected", "session", s.ID, "error", err)
			go func() {
				time.Sleep(time.Second)
				s.closeLocal()
			}()
			return nil, err
		}
		if authed.CompareAndSwap(false, true) {
			release()
			select {
			case h.accepted <- s:
			case <-h.closed:
			}
		}
		return resp, nil
	})
	s.HandleRequest(NSCore, coreResume, func(l *Link, _ []byte) ([]byte, error) {
		if !authed.Load() {
			return nil, errors.New("session is not authorized")
		}
		return nil, nil
	})
	time.AfterFunc(authTimeout, func() {
		if !authed.Load() {
			s.closeLocal()
		}
	})

	h.sessions[id] = s
	return s
}
