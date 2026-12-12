package signal

import (
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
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
	authTimeout   = 30 * time.Second // an unauthorized session is dropped after this
	sessionLinger = 60 * time.Second // a session without links is dropped after this
)

// Dial performs the handshake and authorization over a fresh peer, which becomes the primary link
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

	hellos := make(chan []byte, 1)
	var sess atomic.Pointer[Session]
	var link atomic.Pointer[Link]

	// One reader serves both the handshake and the session, since peer reads cannot be cancelled.
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := p.ReadPacket(buf)
			if err != nil {
				if s, l := sess.Load(), link.Load(); s != nil && l != nil {
					s.removeLink(l)
				}
				return
			}
			if s, l := sess.Load(), link.Load(); s != nil && l != nil {
				s.receive(l, buf[:n])
				continue
			}
			h, err := parseHeader(buf[:n])
			if err != nil || h.sessionID != 0 || n < headerSize+1 || buf[headerSize] != kindHello {
				continue
			}
			select {
			case hellos <- append([]byte(nil), buf[headerSize+1:n]...):
			default:
			}
		}
	}()

	fail := func(err error) (*Session, []byte, error) {
		_ = p.Close()
		return nil, nil, err
	}

	probe := appendPreKey(nil, kindProbe, nil)
	t := time.NewTicker(requestRetry)
	defer t.Stop()

	var nonce [helloNonceSize]byte
	for done := false; !done; {
		if _, err := p.WritePacket(probe); err != nil {
			return fail(err)
		}
		select {
		case body := <-hellos:
			if nonce, err = parseHello(body); err != nil {
				return fail(err)
			}
			done = true
		case <-ctx.Done():
			return fail(fmt.Errorf("waiting for server hello: %w", ctx.Err()))
		case <-t.C:
		}
	}

	sharedKey, ciphertext := pubKey.Encapsulate()
	s, err := newSession(sharedKey, true, log)
	if err != nil {
		return fail(err)
	}
	l, err := s.addLink(p, true, false)
	if err != nil {
		return fail(err)
	}
	sess.Store(s)
	link.Store(l)

	// The key goes out before the first auth request, then keeps being resent until auth is answered.
	keyPkt := appendPreKey(nil, kindKey, append(nonce[:], ciphertext...))
	if _, err := p.WritePacket(keyPkt); err != nil {
		s.closeLocal()
		return nil, nil, err
	}
	keyCtx, stopKey := context.WithCancel(ctx)
	defer stopKey()
	go func() {
		for {
			select {
			case <-keyCtx.Done():
				return
			case <-time.After(requestRetry):
			}
			_, _ = p.WritePacket(keyPkt)
		}
	}()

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

// Join attaches another peer to an established session as a secondary link
func (s *Session) Join(ctx context.Context, p peer.Peer) (*Link, error) {
	l, err := s.addLink(p, false, true)
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	if _, err := s.Request(ctx, l, NSCore, coreJoin, nil); err != nil {
		s.removeLink(l)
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

	mu       sync.Mutex
	sessions map[uint64]*Session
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
		sessions: map[uint64]*Session{},
		accepted: make(chan *Session, 16),
		closed:   make(chan struct{}),
	}, nil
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
			s, l = h.preKey(p, pkt, nonce)
			continue
		}
		s, l = h.join(p, hdr, pkt)
	}
}

// preKey answers probes and turns a valid key packet into the session's primary link
func (h *Hub) preKey(p peer.Peer, pkt []byte, nonce [helloNonceSize]byte) (*Session, *Link) {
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
		s, err := h.session(sharedKey)
		if err != nil {
			return nil, nil
		}
		l, err := s.addLink(p, true, false)
		if err != nil {
			return nil, nil
		}
		return s, l
	}
	return nil, nil
}

// join attaches a peer to an existing session once it sends a valid join request
func (h *Hub) join(p peer.Peer, hdr header, pkt []byte) (*Session, *Link) {
	h.mu.Lock()
	s := h.sessions[hdr.sessionID]
	h.mu.Unlock()
	if s == nil {
		return nil, nil
	}
	ns, id, payload, ok := s.open(hdr, pkt)
	if !ok || ns != NSCore || id != coreJoin {
		return nil, nil
	}
	l, err := s.addLink(p, false, false)
	if err != nil {
		return nil, nil
	}
	s.dispatch(l, ns, id, payload)
	return s, l
}

// session returns the session of a shared key, creating it on first sight
func (h *Hub) session(sharedKey []byte) (*Session, error) {
	id := sessionIDFromKey(sharedKey)

	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.sessions[id]; ok {
		return s, nil
	}

	s, err := newSession(sharedKey, false, h.log)
	if err != nil {
		return nil, err
	}
	s.linger = sessionLinger
	s.onClose = func() {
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
			select {
			case h.accepted <- s:
			case <-h.closed:
			}
		}
		return resp, nil
	})
	s.HandleRequest(NSCore, coreJoin, func(l *Link, _ []byte) ([]byte, error) {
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
	return s, nil
}
