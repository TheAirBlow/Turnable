// Package sfutest provides an in-memory call platform for tests.
package sfutest

import (
	"context"
	"fmt"
	"sync"

	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform/sfu"
)

// Backend is an in-memory call platform where every room hears every other room of the same call
type Backend struct {
	mu    sync.Mutex
	calls map[string][]*room
	next  int
}

// New creates an empty call platform
func New() *Backend { return &Backend{calls: map[string][]*room{}} }

// room is one participant of a Backend call
type room struct {
	f    *Backend
	link string
	in   chan sfu.Packet
	done chan struct{}
	once sync.Once
}

// Create starts a new call and joins it
func (f *Backend) Create(context.Context) (sfu.Room, error) {
	f.mu.Lock()
	f.next++
	link := fmt.Sprintf("call-%d", f.next)
	f.mu.Unlock()
	return f.Join(context.Background(), link)
}

// Join joins a call by its link
func (f *Backend) Join(_ context.Context, link string) (sfu.Room, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &room{f: f, link: link, in: make(chan sfu.Packet, 1024), done: make(chan struct{})}
	f.calls[link] = append(f.calls[link], r)
	return r, nil
}

// Link returns the call link
func (r *room) Link() string { return r.link }

// Packets returns what the other rooms published
func (r *room) Packets() <-chan sfu.Packet { return r.in }

// MTU returns the largest datagram
func (r *room) MTU() int { return 1198 }

// Limits returns no limits
func (r *room) Limits() peer.Limits { return peer.Limits{} }

// Done is closed once the room left
func (r *room) Done() <-chan struct{} { return r.done }

// Publish sends a datagram to every other room of the call
func (r *room) Publish(pkt []byte) error {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	for _, o := range r.f.calls[r.link] {
		if o != r {
			select {
			case o.in <- sfu.Packet{Data: append([]byte(nil), pkt...)}:
			default:
			}
		}
	}
	return nil
}

// Close leaves the call
func (r *room) Close() error {
	r.once.Do(func() {
		close(r.done)
		r.f.mu.Lock()
		rooms := r.f.calls[r.link]
		for i, o := range rooms {
			if o == r {
				r.f.calls[r.link] = append(rooms[:i], rooms[i+1:]...)
				break
			}
		}
		r.f.mu.Unlock()
		close(r.in)
	})
	return nil
}
