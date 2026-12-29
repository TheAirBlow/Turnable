package sfu

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
)

// reservationTTL is how long a call keeps a place for a client that was handed its link
const reservationTTL = time.Minute

// ServerConfig tunes how a server hands out calls
type ServerConfig struct {
	Buffer         string // Join link of the buffer call, a new call is started when empty
	ClientsPerCall int    // Peers a call holds at once
	MaxCalls       int    // Calls one client may be assigned
	Members        int    // Server participants waiting in every call
}

// call is a real call the server prepared for clients, with its participants already waiting
type call struct {
	link    string
	rooms   []Room
	muxes   []*mux
	mu      sync.Mutex
	pending []time.Time // reservations not yet matched by a connecting peer
	dead    bool
}

// load returns the peers in the call plus the places held for clients about to connect
func (c *call) load() int {
	n := 0
	for _, m := range c.muxes {
		n += m.live()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.pending[:0]
	for _, t := range c.pending {
		if time.Since(t) < reservationTTL {
			kept = append(kept, t)
		}
	}
	c.pending = kept
	return n + len(c.pending)
}

// reserve holds a place for a client
func (c *call) reserve() {
	c.mu.Lock()
	c.pending = append(c.pending, time.Now())
	c.mu.Unlock()
}

// claim releases the oldest reservation once its client connected
func (c *call) claim() {
	c.mu.Lock()
	if len(c.pending) > 0 {
		c.pending = c.pending[1:]
	}
	c.mu.Unlock()
}

// Server is the server side of a call platform, hosting the buffer call and the calls assigned to clients
type Server struct {
	backend Backend
	cfg     ServerConfig
	log     *slog.Logger
	accept  chan peer.Peer
	buffer  Room
	ctx     context.Context
	cancel  context.CancelFunc

	mu    sync.Mutex
	calls []*call
}

// Serve joins the buffer call and waits for clients
func Serve(ctx context.Context, backend Backend, cfg ServerConfig, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	cfg.ClientsPerCall = max(cfg.ClientsPerCall, 1)
	cfg.MaxCalls = max(cfg.MaxCalls, 1)
	cfg.Members = max(cfg.Members, 1)

	var buffer Room
	var err error
	if cfg.Buffer != "" {
		buffer, err = backend.Join(ctx, cfg.Buffer)
	} else {
		buffer, err = backend.Create(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("buffer call: %w", err)
	}

	sctx, cancel := context.WithCancel(context.Background())
	s := &Server{backend: backend, cfg: cfg, log: log, accept: make(chan peer.Peer, 64), buffer: buffer, ctx: sctx, cancel: cancel}
	newMux(buffer, s.accept, nil, nil)
	log.Info("buffer call ready", "link", buffer.Link())
	return s, nil
}

// BufferLink returns the join link of the buffer call
func (s *Server) BufferLink() string { return s.buffer.Link() }

// Accept returns the peers clients open in the buffer call and in the calls assigned to them
func (s *Server) Accept() <-chan peer.Peer { return s.accept }

// HandleExternalSignaling answers a client's request with the calls prepared for it
func (s *Server) HandleExternalSignaling(ctx context.Context, body []byte) ([]byte, error) {
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("failed to parse sfu request: %w", err)
	}
	want := min(max(req.Calls, 1), s.cfg.MaxCalls)

	s.mu.Lock()
	defer s.mu.Unlock()

	var resp response
	used := map[*call]bool{}
	for len(resp.Links) < want {
		c := s.spare(used)
		if c == nil {
			var err error
			if c, err = s.startCall(ctx); err != nil {
				if len(resp.Links) == 0 {
					return nil, err
				}
				s.log.Warn("sfu could not start another call", "error", err)
				break
			}
		}
		c.reserve()
		used[c] = true
		resp.Links = append(resp.Links, c.link)
	}
	return json.Marshal(resp)
}

// spare returns a live call with room for one more client, other than the ones already used
func (s *Server) spare(used map[*call]bool) *call {
	for _, c := range s.calls {
		if !used[c] && !c.dead && c.load() < s.cfg.ClientsPerCall {
			return c
		}
	}
	return nil
}

// startCall creates a call and has every server participant join it
func (s *Server) startCall(ctx context.Context) (*call, error) {
	first, err := s.backend.Create(ctx)
	if err != nil {
		return nil, fmt.Errorf("start call: %w", err)
	}
	c := &call{link: first.Link(), rooms: []Room{first}}
	for i := 1; i < s.cfg.Members; i++ {
		room, err := s.backend.Join(ctx, c.link)
		if err != nil {
			s.closeCall(c)
			return nil, fmt.Errorf("join call as member %d: %w", i, err)
		}
		c.rooms = append(c.rooms, room)
	}

	members := uint32(len(c.rooms))
	for i, room := range c.rooms {
		owns := func(tag uint32) bool { return tag%members == uint32(i) }
		c.muxes = append(c.muxes, newMux(room, s.accept, owns, c.claim))
		go s.watch(c, room)
	}
	s.calls = append(s.calls, c)
	s.log.Info("call ready for clients", "link", c.link, "members", members)
	return c, nil
}

// watch retires a call as soon as one of its rooms ends
func (s *Server) watch(c *call, room Room) {
	select {
	case <-room.Done():
	case <-s.ctx.Done():
		return
	}
	s.mu.Lock()
	c.dead = true
	for i, other := range s.calls {
		if other == c {
			s.calls = append(s.calls[:i], s.calls[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
	s.log.Warn("call ended, clients in it must reconnect", "link", c.link)
	s.closeCall(c)
}

// closeCall leaves every room of a call
func (s *Server) closeCall(c *call) {
	for _, m := range c.muxes {
		m.close()
	}
	for _, r := range c.rooms {
		_ = r.Close()
	}
}

// Close leaves every call
func (s *Server) Close() error {
	s.cancel()
	s.mu.Lock()
	calls := s.calls
	s.calls = nil
	s.mu.Unlock()
	for _, c := range calls {
		s.closeCall(c)
	}
	return s.buffer.Close()
}

var _ platform.Listener = (*Server)(nil)
