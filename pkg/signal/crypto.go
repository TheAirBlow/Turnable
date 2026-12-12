package signal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"sync/atomic"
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

// channel is the authenticated encryption of one peer, keyed by that peer's own key exchange
type channel struct {
	id      uint64 // Public channel ID, derived from the shared key
	tx      directionalAEAD
	rx      directionalAEAD
	counter atomic.Uint64
	replay  replayWindow
}

// newChannel builds the channel of a key exchange for one end
func newChannel(sharedKey []byte, client bool) (*channel, error) {
	c2s, err := newDirectional(sharedKey, "client->server")
	if err != nil {
		return nil, err
	}
	s2c, err := newDirectional(sharedKey, "server->client")
	if err != nil {
		return nil, err
	}
	ch := &channel{id: sessionIDFromKey(sharedKey)}
	if client {
		ch.tx, ch.rx = c2s, s2c
	} else {
		ch.tx, ch.rx = s2c, c2s
	}
	return ch, nil
}

// open authenticates a packet whose header was already parsed and returns a copy of its contents
func (c *channel) open(h header, pkt []byte) (ns, id byte, payload []byte, ok bool) {
	if h.sessionID != c.id || len(pkt) < headerSize+innerSize+tagSize {
		return 0, 0, nil, false
	}

	body, tag := pkt[:len(pkt)-tagSize], pkt[len(pkt)-tagSize:]
	nonce := c.rx.nonce(h.counter)
	if _, err := c.rx.aead.Open(nil, nonce[:], tag, body); err != nil {
		return 0, 0, nil, false
	}
	if !c.replay.check(h.counter) {
		return 0, 0, nil, false
	}
	return body[headerSize], body[headerSize+1], append([]byte(nil), body[headerSize+innerSize:]...), true
}

// seal builds an authenticated packet, its contents are sent as they are
func (c *channel) seal(ns, id byte, payload []byte) []byte {
	counter := c.counter.Add(1)
	out := make([]byte, headerSize, headerSize+innerSize+len(payload)+tagSize)
	binary.BigEndian.PutUint64(out[0:8], c.id)
	binary.BigEndian.PutUint64(out[8:16], counter)
	out = append(out, ns, id)
	out = append(out, payload...)

	// An empty plaintext makes the AEAD a pure authenticator over the whole packet
	nonce := c.tx.nonce(counter)
	return c.tx.aead.Seal(out, nonce[:], nil, out)
}

// resumeProof proves knowledge of a session's secret to a new channel
func resumeProof(secret []byte, channelID uint64) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("resume"))
	m.Write(binary.BigEndian.AppendUint64(nil, channelID))
	return m.Sum(nil)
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
