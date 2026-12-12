package signal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
)

// DeriveTunnelMaterial derives a directional AES key and nonce prefix from a shared key
func DeriveTunnelMaterial(sharedKey []byte, label string) ([]byte, [4]byte) {
	keyHash := sha256.Sum256(append(append([]byte{}, sharedKey...), []byte(" key "+label)...))
	prefixHash := sha256.Sum256(append(append([]byte{}, sharedKey...), []byte(" nonce "+label)...))
	var prefix [4]byte
	copy(prefix[:], prefixHash[:4])
	return keyHash[:], prefix
}

// NewTunnelAEAD creates a new AES-256-GCM-12 AEAD used to authenticate tunnel packets
func NewTunnelAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize aes cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithTagSize(block, 12)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize aes-gcm: %w", err)
	}
	return aead, nil
}

// sessionIDFromKey derives the public session ID both sides compute from the shared key
func sessionIDFromKey(sharedKey []byte) uint64 {
	h := sha256.Sum256(append(append([]byte{}, sharedKey...), " session id"...))
	id := binary.BigEndian.Uint64(h[:8])
	if id == 0 {
		id = 1
	}
	return id
}

// directionalAEAD is one direction of a session's authentication
type directionalAEAD struct {
	aead   cipher.AEAD
	prefix [4]byte
}

// newDirectional builds the AEAD for one direction of a session
func newDirectional(sharedKey []byte, label string) (directionalAEAD, error) {
	key, prefix := DeriveTunnelMaterial(sharedKey, label)
	aead, err := NewTunnelAEAD(key)
	return directionalAEAD{aead: aead, prefix: prefix}, err
}

// nonce builds the 12-byte nonce for a packet counter
func (d directionalAEAD) nonce(counter uint64) [12]byte {
	var n [12]byte
	copy(n[:4], d.prefix[:])
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

// replayWindowSize is wide enough to accept packets reordered across slow and fast peers
const replayWindowSize = 8192

// replayWindow rejects duplicate counters and anything older than the window
type replayWindow struct {
	mu      sync.Mutex
	highest uint64
	bits    [replayWindowSize / 64]uint64
}

// check reports whether counter is new and marks it as seen when it is
func (w *replayWindow) check(counter uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if counter > w.highest {
		shift := counter - w.highest
		if shift >= replayWindowSize {
			w.bits = [replayWindowSize / 64]uint64{}
		} else {
			for i := w.highest + 1; i <= counter; i++ {
				w.clear(i)
			}
		}
		w.highest = counter
		w.set(counter)
		return true
	}

	if w.highest-counter >= replayWindowSize {
		return false
	}
	if w.isSet(counter) {
		return false
	}
	w.set(counter)
	return true
}

// set marks a counter as seen
func (w *replayWindow) set(c uint64) { w.bits[(c/64)%uint64(len(w.bits))] |= 1 << (c % 64) }

// clear forgets a counter
func (w *replayWindow) clear(c uint64) { w.bits[(c/64)%uint64(len(w.bits))] &^= 1 << (c % 64) }

// isSet reports whether a counter was seen
func (w *replayWindow) isSet(c uint64) bool {
	return w.bits[(c/64)%uint64(len(w.bits))]&(1<<(c%64)) != 0
}
