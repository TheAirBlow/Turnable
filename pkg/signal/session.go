package signal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
)

// ErrSessionClosed is returned by operations on a closed session
var ErrSessionClosed = errors.New("session closed")

// requestRetry is how often an unanswered request is resent
const requestRetry = 400 * time.Millisecond

// Handler receives a verified packet of a registered namespace
type Handler func(l *Link, id byte, payload []byte)

// RequestHandler answers a request, the returned error is sent back to the requester as a rejection
type RequestHandler func(l *Link, body []byte) ([]byte, error)

// Observer is told about links joining and leaving a session
type Observer interface {
	LinkAdded(l *Link)
	LinkRemoved(l *Link)
}

// RejectedError is a request rejected by the remote side
type RejectedError struct {
	Msg string // Rejection reason sent by the remote side
}

// Error returns the rejection reason
func (e *RejectedError) Error() string { return "rejected by remote: " + e.Msg }

// Link is one peer attached to a session
type Link struct {
	ID      int       // Link index, unique within the session
	Primary bool      // Whether this is the peer the session was established on
	Peer    peer.Peer // Underlying peer
	s       *Session
	closed  atomic.Bool
	remote  atomic.Uint32 // Rate limit the remote side reported for this link in bytes/sec, 0 when none
}

// Session returns the session this link belongs to
func (l *Link) Session() *Session { return l.s }

// Send authenticates and sends one packet over this link
func (l *Link) Send(ns, id byte, payload []byte) error {
	return l.s.sendOn(l, ns, id, payload)
}

// Bandwidth returns the rate limit of this link in bytes/sec, 0 when unlimited
func (l *Link) Bandwidth() float64 {
	if b := l.Peer.Limits().Bandwidth; b > 0 {
		return b
	}
	return float64(l.remote.Load())
}

// announceLimit tells the remote side this link's rate limit, if it has one
func (s *Session) announceLimit(ctx context.Context, l *Link) error {
	b := l.Peer.Limits().Bandwidth
	if b <= 0 {
		return nil
	}
	body := binary.BigEndian.AppendUint32(nil, uint32(min(b, math.MaxUint32)))
	_, err := s.Request(ctx, l, NSCore, coreLimit, body)
	return err
}

// MaxPayload returns the largest payload Send accepts on this link
func (l *Link) MaxPayload() int {
	return l.Peer.MTU() - Overhead
}

// Session is an authenticated association spread over any number of links
type Session struct {
	ID     uint64 // Public session ID
	client bool

	tx      directionalAEAD
	rx      directionalAEAD
	counter atomic.Uint64
	replay  replayWindow

	mu       sync.RWMutex
	links    map[int]*Link
	nextLink int
	observer Observer
	handlers [256]Handler
	requests map[uint32]chan reqResult // pending requests by request ID
	nextReq  atomic.Uint32
	reqNS    map[uint16]RequestHandler // request handlers by namespace<<8|id
	answered map[uint32][]byte         // recent responses by remote request ID, resent on duplicates

	// Values the server attaches after authorization
	Values sync.Map

	linger time.Duration // how long a session without links survives, 0 for forever

	done      chan struct{}
	closeOnce sync.Once
	onClose   func()
	log       *slog.Logger
}

// reqResult is the outcome of a request
type reqResult struct {
	body []byte
	err  error
}

// newSession builds a session from the handshake's shared key
func newSession(sharedKey []byte, client bool, log *slog.Logger) (*Session, error) {
	c2s, err := newDirectional(sharedKey, "client->server")
	if err != nil {
		return nil, err
	}
	s2c, err := newDirectional(sharedKey, "server->client")
	if err != nil {
		return nil, err
	}

	s := &Session{
		ID:       sessionIDFromKey(sharedKey),
		client:   client,
		links:    map[int]*Link{},
		requests: map[uint32]chan reqResult{},
		reqNS:    map[uint16]RequestHandler{},
		answered: map[uint32][]byte{},
		done:     make(chan struct{}),
		log:      log,
	}
	if client {
		s.tx, s.rx = c2s, s2c
	} else {
		s.tx, s.rx = s2c, c2s
	}
	s.handlers[NSCore] = s.requestDispatcher(NSCore)
	s.HandleRequest(NSCore, coreLimit, func(l *Link, body []byte) ([]byte, error) {
		if len(body) != 4 {
			return nil, errors.New("malformed limit")
		}
		l.remote.Store(binary.BigEndian.Uint32(body))
		return nil, nil
	})
	return s, nil
}

// IsClient reports whether this is the client end of the session
func (s *Session) IsClient() bool { return s.client }

// Done is closed once the session closes
func (s *Session) Done() <-chan struct{} { return s.done }

// SetObserver registers the observer of link changes, replaying the links already attached
func (s *Session) SetObserver(o Observer) {
	s.mu.Lock()
	s.observer = o
	links := s.linksLocked()
	s.mu.Unlock()
	for _, l := range links {
		o.LinkAdded(l)
	}
}

// Handle registers the handler of a namespace
func (s *Session) Handle(ns byte, h Handler) {
	if ns == NSCore {
		panic("signal: core namespace is reserved")
	}
	s.mu.Lock()
	s.handlers[ns] = h
	s.mu.Unlock()
}

// HandleRequest registers the handler answering requests with the given namespace and packet ID
func (s *Session) HandleRequest(ns, id byte, h RequestHandler) {
	s.mu.Lock()
	s.reqNS[uint16(ns)<<8|uint16(id&^responseFlag)] = h
	s.mu.Unlock()
	s.mu.Lock()
	if s.handlers[ns] == nil {
		s.handlers[ns] = s.requestDispatcher(ns)
	}
	s.mu.Unlock()
}

// Links returns the currently attached links
func (s *Session) Links() []*Link {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.linksLocked()
}

// linksLocked lists links in order, mu must be held
func (s *Session) linksLocked() []*Link {
	out := make([]*Link, 0, len(s.links))
	for i := 0; i < s.nextLink; i++ {
		if l, ok := s.links[i]; ok {
			out = append(out, l)
		}
	}
	return out
}

// addLink attaches a peer and starts reading from it
func (s *Session) addLink(p peer.Peer, primary bool, read bool) (*Link, error) {
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return nil, ErrSessionClosed
	default:
	}
	l := &Link{ID: s.nextLink, Primary: primary, Peer: p, s: s}
	s.nextLink++
	s.links[l.ID] = l
	obs := s.observer
	s.mu.Unlock()

	s.log.Debug("link added", "session", s.ID, "link", l.ID)
	if obs != nil {
		obs.LinkAdded(l)
	}
	if read {
		go s.readLoop(l)
	}
	return l, nil
}

// removeLink detaches a link and closes its peer
func (s *Session) removeLink(l *Link) {
	if !l.closed.CompareAndSwap(false, true) {
		return
	}
	_ = l.Peer.Close()

	s.mu.Lock()
	delete(s.links, l.ID)
	obs := s.observer
	empty := len(s.links) == 0
	s.mu.Unlock()

	s.log.Debug("link removed", "session", s.ID, "link", l.ID)
	if obs != nil {
		obs.LinkRemoved(l)
	}
	if empty && s.linger > 0 {
		time.AfterFunc(s.linger, func() {
			if len(s.Links()) == 0 {
				s.closeLocal()
			}
		})
	}
}

// RemoveLink detaches a link that was found dead
func (s *Session) RemoveLink(l *Link) { s.removeLink(l) }

// readLoop verifies and dispatches everything arriving on a link
func (s *Session) readLoop(l *Link) {
	buf := make([]byte, 65536)
	for {
		n, err := l.Peer.ReadPacket(buf)
		if err != nil {
			s.removeLink(l)
			return
		}
		s.receive(l, buf[:n])
	}
}

// receive verifies one packet and dispatches it, silently dropping anything invalid
func (s *Session) receive(l *Link, pkt []byte) {
	h, err := parseHeader(pkt)
	if err != nil || h.sessionID != s.ID {
		return
	}
	ns, id, payload, ok := s.open(h, pkt)
	if !ok {
		return
	}
	s.dispatch(l, ns, id, payload)
}

// dispatch hands a verified packet to its namespace handler
func (s *Session) dispatch(l *Link, ns, id byte, payload []byte) {
	s.mu.RLock()
	handler := s.handlers[ns]
	s.mu.RUnlock()
	if handler != nil {
		handler(l, id, payload)
	}
}

// open authenticates a packet whose header was already parsed and returns a copy of its contents
func (s *Session) open(h header, pkt []byte) (ns, id byte, payload []byte, ok bool) {
	if len(pkt) < headerSize+innerSize+tagSize {
		return 0, 0, nil, false
	}

	body, tag := pkt[:len(pkt)-tagSize], pkt[len(pkt)-tagSize:]
	nonce := s.rx.nonce(h.counter)
	if _, err := s.rx.aead.Open(nil, nonce[:], tag, body); err != nil {
		return 0, 0, nil, false
	}
	if !s.replay.check(h.counter) {
		return 0, 0, nil, false
	}
	return body[headerSize], body[headerSize+1], append([]byte(nil), body[headerSize+innerSize:]...), true
}

// seal builds an authenticated packet, its contents are sent as they are
func (s *Session) seal(ns, id byte, payload []byte) []byte {
	counter := s.counter.Add(1)
	out := make([]byte, headerSize, headerSize+innerSize+len(payload)+tagSize)
	binary.BigEndian.PutUint64(out[0:8], s.ID)
	binary.BigEndian.PutUint64(out[8:16], counter)
	out = append(out, ns, id)
	out = append(out, payload...)

	// An empty plaintext makes the AEAD a pure authenticator over the whole packet
	nonce := s.tx.nonce(counter)
	return s.tx.aead.Seal(out, nonce[:], nil, out)
}

// sendOn authenticates and writes a packet to one link
func (s *Session) sendOn(l *Link, ns, id byte, payload []byte) error {
	if l.closed.Load() {
		return peer.ErrClosed
	}
	if len(payload) > l.MaxPayload() {
		return fmt.Errorf("payload of %d bytes exceeds link limit of %d", len(payload), l.MaxPayload())
	}
	_, err := l.Peer.WritePacket(s.seal(ns, id, payload))
	return err
}

// Request sends a request over a link, resending it until answered, rejected or ctx ends
func (s *Session) Request(ctx context.Context, l *Link, ns, id byte, body []byte) ([]byte, error) {
	reqID := s.nextReq.Add(1)
	ch := make(chan reqResult, 1)
	s.mu.Lock()
	s.requests[reqID] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.requests, reqID)
		s.mu.Unlock()
	}()

	pkt := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(body)), reqID)
	pkt = append(pkt, body...)

	t := time.NewTicker(requestRetry)
	defer t.Stop()
	for {
		if err := l.Send(ns, id&^responseFlag, pkt); err != nil {
			return nil, err
		}
		select {
		case r := <-ch:
			return r.body, r.err
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.done:
			return nil, ErrSessionClosed
		case <-t.C:
		}
	}
}

// maxAnswered bounds the cache of responses kept for duplicate requests
const maxAnswered = 256

// requestDispatcher returns the handler routing requests and responses of a namespace
func (s *Session) requestDispatcher(ns byte) Handler {
	return func(l *Link, id byte, payload []byte) {
		if ns == NSCore && id == coreClose {
			go s.closeLocal()
			return
		}
		if len(payload) < 4 {
			return
		}
		reqID := binary.BigEndian.Uint32(payload[:4])

		if id&responseFlag != 0 {
			if len(payload) < 5 {
				return
			}
			body := payload[5:]
			s.mu.RLock()
			ch := s.requests[reqID]
			s.mu.RUnlock()
			if ch == nil {
				return
			}
			var r reqResult
			if payload[4] == 0 {
				r.body = body
			} else {
				r.err = &RejectedError{Msg: string(body)}
			}
			select {
			case ch <- r:
			default:
			}
			return
		}

		key := reqID ^ uint32(ns)<<24 ^ uint32(id)<<16
		s.mu.Lock()
		cached, seen := s.answered[key]
		h := s.reqNS[uint16(ns)<<8|uint16(id)]
		s.mu.Unlock()
		if seen {
			_ = l.Send(ns, id|responseFlag, cached)
			return
		}
		if h == nil {
			return
		}

		resp, err := h(l, payload[4:])
		out := binary.BigEndian.AppendUint32(nil, reqID)
		if err != nil {
			out = append(out, 1)
			out = append(out, err.Error()...)
		} else {
			out = append(out, 0)
			out = append(out, resp...)
		}

		s.mu.Lock()
		if len(s.answered) >= maxAnswered {
			clear(s.answered)
		}
		s.answered[key] = out
		s.mu.Unlock()
		_ = l.Send(ns, id|responseFlag, out)
	}
}

// Close notifies the remote side and closes the session and all its links
func (s *Session) Close() error {
	for _, l := range s.Links() {
		for range 3 {
			_ = l.Send(NSCore, coreClose, nil)
		}
	}
	s.closeLocal()
	return nil
}

// closeLocal closes the session without notifying the remote side
func (s *Session) closeLocal() {
	s.closeOnce.Do(func() {
		close(s.done)
		for _, l := range s.Links() {
			s.removeLink(l)
		}
		if s.onClose != nil {
			s.onClose()
		}
	})
}
