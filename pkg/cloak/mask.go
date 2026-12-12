package cloak

import (
	"context"
	"sync"

	"github.com/theairblow/turnable/pkg/peer"
)

// maskKey is XORed over every packet, both ends share it
var maskKey = [...]byte{
	0x22, 0x46, 0x0d, 0xf0, 0xa7, 0xbe, 0x65, 0x3c,
	0xad, 0x47, 0x78, 0xcf, 0xea, 0x12, 0x83, 0x50,
	0x02, 0xb5, 0x13, 0xdd, 0xb9, 0xe8, 0xc0, 0x7e,
	0x69, 0x8c, 0xed, 0x00, 0xa3, 0x73, 0x9a, 0xa3,
}

// MaskHandler represents a cloak that XORs packets with a fixed byte sequence
//
// It only keeps the signaling magic and headers from showing as plaintext, anyone who knows the sequence reads everything.
type MaskHandler struct{}

// ID returns the unique ID of this handler
func (M *MaskHandler) ID() string {
	return "mask"
}

// Overhead returns zero, the packet length is unchanged
func (M *MaskHandler) Overhead() int {
	return 0
}

// Wrap masks every packet of the peer
func (M *MaskHandler) Wrap(_ context.Context, _ Side, p peer.Peer) (peer.Peer, error) {
	return &maskPeer{Peer: p, buf: make([]byte, 0, p.MTU())}, nil
}

// maskPeer XORs outgoing packets and unmasks incoming ones
type maskPeer struct {
	peer.Peer

	mu  sync.Mutex // guards buf
	buf []byte     // holds the masked packet being sent
}

// xorKey XORs b with the repeating mask sequence
func xorKey(dst, src []byte) {
	for i := range src {
		dst[i] = src[i] ^ maskKey[i%len(maskKey)]
	}
}

// ReadPacket reads a packet and unmasks it in place
func (m *maskPeer) ReadPacket(b []byte) (int, error) {
	n, err := m.Peer.ReadPacket(b)
	if err != nil {
		return n, err
	}
	xorKey(b[:n], b[:n])
	return n, nil
}

// WritePacket masks the packet into a scratch buffer and sends it
func (m *maskPeer) WritePacket(b []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.buf = append(m.buf[:0], b...)
	xorKey(m.buf, m.buf)
	return m.Peer.WritePacket(m.buf)
}
