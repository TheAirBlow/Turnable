// Package peer defines peer connections, the unreliable datagram paths every other layer runs on.
package peer

import (
	"errors"
	"net"
)

// ErrClosed is returned by operations on a closed peer
var ErrClosed = errors.New("peer closed")

// Limits describes the platform-imposed constraints of a peer connection
type Limits struct {
	Bandwidth float64 // Outbound rate limit in bytes/sec, 0 for unlimited
}

// Peer is one unreliable datagram path to the remote side, already cloaked
type Peer interface {
	ReadPacket(p []byte) (int, error)  // Reads one packet, blocking until one arrives or the peer closes
	WritePacket(p []byte) (int, error) // Writes one packet, which may be silently dropped
	Close() error                      // Closes the peer
	MTU() int                          // Largest payload accepted by WritePacket
	Limits() Limits                    // Platform-imposed limits for this peer
	RemoteAddr() net.Addr              // Remote address, informational only
}

// Overheader is implemented by every layer that adds per-packet overhead
type Overheader interface {
	Overhead() int // Bytes added to each packet by this layer
}
