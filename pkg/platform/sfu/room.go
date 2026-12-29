// Package sfu tunnels peers through a call platform's SFU, where every participant's media is forwarded to the others.
package sfu

import (
	"context"

	"github.com/theairblow/turnable/pkg/peer"
)

// Packet is a datagram forwarded by the SFU from another participant
type Packet struct {
	Data []byte // Datagram payload
}

// Room is one joined call, a broadcast datagram channel shared by every participant
type Room interface {
	Link() string             // Link other participants use to join the call
	Publish(pkt []byte) error // Sends a datagram to every other participant, it may be silently dropped
	Packets() <-chan Packet   // Datagrams from the other participants, closed once the room ends
	MTU() int                 // Largest datagram accepted by Publish
	Limits() peer.Limits      // Platform-imposed limits for the room
	Done() <-chan struct{}    // Closed once the room has ended
	Close() error             // Leaves the call
}

// Backend is a call platform able to host and join rooms
type Backend interface {
	Create(ctx context.Context) (Room, error)            // Starts a new call and joins it
	Join(ctx context.Context, link string) (Room, error) // Joins an existing call by its link
}
