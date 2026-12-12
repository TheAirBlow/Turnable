// Package signal implements the handshake, authentication and namespaced packets of a session.
package signal

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Protocol identification sent by the server in its hello
const (
	Magic   = "TRNBL" // Protocol magic
	Version = 2       // Protocol version
)

// Namespaces of the signaling protocol
const (
	NSCore      byte = 0x00 // Handshake, auth, join, close
	NSTransport byte = 0x01 // Transport packets
	NSExtSignal byte = 0x02 // External signaling relayed for signaling_only platforms
	NSPlatform  byte = 0x10 // First namespace available to platforms
)

// Packet IDs of the core namespace
const (
	coreAuth   byte = 0x01 // Client authorization request, opens a session
	coreResume byte = 0x02 // Peer attaches to an established session, proving it holds its secret
	coreClose  byte = 0x03 // Session is being closed
	coreLimit  byte = 0x04 // Sender tells the remote side its per-link rate limit
)

// responseFlag marks a request's response packet ID
const responseFlag byte = 0x80

// Pre-key packet kinds, sent with a zero channel ID
const (
	kindProbe byte = 0x01 // Client asks the server to say hello
	kindHello byte = 0x02 // Server announces the protocol magic and version
	kindKey   byte = 0x03 // Client acknowledges the hello and sends its ML-KEM ciphertext
)

// Frame layout sizes
const (
	headerSize = 16 // channel ID and packet counter, sent in clear
	tagSize    = 12 // Authentication tag
	innerSize  = 2  // namespace and packet ID
)

// Overhead is the number of bytes each signaling packet adds to its payload
const Overhead = headerSize + innerSize + tagSize

// helloNonceSize is the random server nonce the client must echo back with its key
const helloNonceSize = 16

// errShortPacket is a packet too short to hold a header
var errShortPacket = errors.New("signaling packet too short")

// header is the clear part of every signaling packet
type header struct {
	sessionID uint64 // channel ID
	counter   uint64
}

// parseHeader reads the clear header of a packet
func parseHeader(p []byte) (header, error) {
	if len(p) < headerSize {
		return header{}, errShortPacket
	}
	return header{
		sessionID: binary.BigEndian.Uint64(p[0:8]),
		counter:   binary.BigEndian.Uint64(p[8:16]),
	}, nil
}

// appendPreKey builds a pre-key packet of the given kind
func appendPreKey(dst []byte, kind byte, body []byte) []byte {
	dst = append(dst, make([]byte, headerSize)...)
	dst = append(dst, kind)
	return append(dst, body...)
}

// helloBody builds the server hello body
func helloBody(nonce [helloNonceSize]byte) []byte {
	b := make([]byte, 0, len(Magic)+1+helloNonceSize)
	b = append(b, Magic...)
	b = append(b, Version)
	return append(b, nonce[:]...)
}

// parseHello verifies the server hello and returns its nonce
func parseHello(body []byte) ([helloNonceSize]byte, error) {
	var nonce [helloNonceSize]byte
	if len(body) < len(Magic)+1+helloNonceSize || string(body[:len(Magic)]) != Magic {
		return nonce, errors.New("not a turnable server")
	}
	if v := body[len(Magic)]; v != Version {
		return nonce, &VersionError{Server: v}
	}
	copy(nonce[:], body[len(Magic)+1:])
	return nonce, nil
}

// VersionError reports a protocol version mismatch with the server
type VersionError struct {
	Server byte // Version announced by the server
}

// Error describes the mismatch
func (e *VersionError) Error() string {
	return fmt.Sprintf("unsupported server protocol version %d, expected %d", e.Server, Version)
}
