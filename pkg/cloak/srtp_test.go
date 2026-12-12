package cloak

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
)

// wrapPair runs both ends of the handshake over a simulated link
func wrapPair(t *testing.T, link peer.LinkProfile) (client, server, rawClient, rawServer peer.Peer) {
	return wrapPairTapped(t, link, nil)
}

// wrapPairTapped is wrapPair with every packet the client writes also passed to tap
func wrapPairTapped(t *testing.T, link peer.LinkProfile, tap func([]byte)) (client, server, rawClient, rawServer peer.Peer) {
	t.Helper()
	rawClient, rawServer = peer.NewSimPair("t", link, link, 1)
	t.Cleanup(func() { rawClient.Close() })
	clientSide := rawClient
	if tap != nil {
		clientSide = &captureWrites{Peer: rawClient, tap: tap}
	}

	type result struct {
		p   peer.Peer
		err error
	}
	srv := make(chan result, 1)
	go func() {
		p, err := (&SRTPHandler{}).Wrap(context.Background(), Server, rawServer)
		srv <- result{p, err}
	}()

	client, err := (&SRTPHandler{}).Wrap(context.Background(), Client, clientSide)
	if err != nil {
		t.Fatal(err)
	}
	r := <-srv
	if r.err != nil {
		t.Fatal(r.err)
	}
	return client, r.p, rawClient, rawServer
}

// readWithin reads one packet or fails the test after a second
func readWithin(t *testing.T, p peer.Peer) []byte {
	t.Helper()
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 2048)
		n, err := p.ReadPacket(buf)
		ch <- result{buf[:n], err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.b
	case <-time.After(time.Second):
		t.Fatal("no packet")
		return nil
	}
}

// TestSRTPRoundTrip checks the handshake, payload integrity both ways and MTU accounting
func TestSRTPRoundTrip(t *testing.T) {
	client, server, _, _ := wrapPair(t, peer.LinkProfile{MTU: 1400})

	if want := 1400 - rtpHeaderLen - srtpTagLen; client.MTU() != want || server.MTU() != want {
		t.Fatalf("mtu %d, want %d", client.MTU(), want)
	}

	payload := bytes.Repeat([]byte{0xAB}, 100)
	for range 3 {
		if _, err := client.WritePacket(payload); err != nil {
			t.Fatal(err)
		}
		if got := readWithin(t, server); !bytes.Equal(got, payload) {
			t.Fatalf("client to server: got %d bytes", len(got))
		}
		if _, err := server.WritePacket(payload); err != nil {
			t.Fatal(err)
		}
		if got := readWithin(t, client); !bytes.Equal(got, payload) {
			t.Fatalf("server to client: got %d bytes", len(got))
		}
	}

	if _, err := client.WritePacket(make([]byte, client.MTU()+1)); err == nil {
		t.Fatal("oversize packet accepted")
	}
}

// TestDeriveKey checks the key derivation against the RFC 3711 appendix B.3 test vectors
func TestDeriveKey(t *testing.T) {
	key, _ := hex.DecodeString("E1F97A0D3E018BE0D64FA32C06DE4139")
	salt, _ := hex.DecodeString("0EC675AD498AFEEBB6960B3AABE6")

	for _, c := range []struct {
		label byte
		n     int
		want  string
	}{
		{srtpLabelEnc, srtpKeyLen, "c61e7a93744f39ee10734afe3ff7a087"},
		{srtpLabelSalt, srtpSaltLen, "30cbbc08863d8c85d49db34a9ae1"},
		{srtpLabelAuth, 20, "cebe321f6ff7716b6fd4ab49af256a156d38baa4"},
	} {
		got, err := deriveKey(key, salt, c.label, c.n)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != c.want {
			t.Errorf("label %d: got %x, want %s", c.label, got, c.want)
		}
	}
}

// TestKeystream checks the AES-CM keystream against the RFC 3711 appendix B.2 test vector
func TestKeystream(t *testing.T) {
	key, _ := hex.DecodeString("2B7E151628AED2A6ABF7158809CF4F3C")
	salt, _ := hex.DecodeString("F0F1F2F3F4F5F6F7F8F9FAFBFCFD")
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ks := keystream{block: block}
	copy(ks.salt[:], salt)

	out := make([]byte, 32)
	ks.xor(out, make([]byte, 32), 0, 0, 0)
	if want := "e03ead0935c95e80e166b16dd92b4eb4d23513162b02d0f72a43a2fe4a5f97ab"; hex.EncodeToString(out) != want {
		t.Fatalf("keystream %x, want %s", out, want)
	}
}

// TestSRTPMasksPayload checks the payload on the wire differs from what was sent, and a different packet masks differently
func TestSRTPMasksPayload(t *testing.T) {
	var wire [][]byte
	client, server, _, _ := wrapPairTapped(t, peer.LinkProfile{MTU: 1400}, func(b []byte) { wire = append(wire, append([]byte(nil), b...)) })

	payload := bytes.Repeat([]byte("TRNBL"), 20)
	wire = nil
	for range 2 {
		if _, err := client.WritePacket(payload); err != nil {
			t.Fatal(err)
		}
		if got := readWithin(t, server); !bytes.Equal(got, payload) {
			t.Fatal("payload mismatch")
		}
	}

	if len(wire) != 2 {
		t.Fatalf("captured %d packets", len(wire))
	}
	for i, w := range wire {
		if bytes.Contains(w, []byte("TRNBL")) {
			t.Fatalf("packet %d carries the plaintext magic", i)
		}
	}
	if bytes.Equal(wire[0][rtpHeaderLen:], wire[1][rtpHeaderLen:]) {
		t.Fatal("identical payloads masked identically")
	}
}

// captureWrites passes every written packet to tap
type captureWrites struct {
	peer.Peer
	tap func([]byte)
}

// WritePacket taps the packet before sending it
func (c *captureWrites) WritePacket(b []byte) (int, error) {
	c.tap(b)
	return c.Peer.WritePacket(b)
}

// TestSRTPRejectsForgedPackets checks packets with a bad tag are dropped
func TestSRTPRejectsForgedPackets(t *testing.T) {
	client, server, rawClient, _ := wrapPair(t, peer.LinkProfile{MTU: 1400})

	forged := append([]byte{rtpVersion, rtpPayloadType, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}, bytes.Repeat([]byte{7}, 40)...)
	if _, err := rawClient.WritePacket(forged); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WritePacket([]byte("real")); err != nil {
		t.Fatal(err)
	}
	if got := readWithin(t, server); string(got) != "real" {
		t.Fatalf("got %q", got)
	}
}

// TestSRTPSequenceRollover checks the rollover counter stays in step across a sequence wrap
func TestSRTPSequenceRollover(t *testing.T) {
	client, server, _, _ := wrapPair(t, peer.LinkProfile{MTU: 1400})
	client.(*srtpPeer).seq = 0xFFFE

	for i := range 6 {
		msg := []byte{byte(i)}
		if _, err := client.WritePacket(msg); err != nil {
			t.Fatal(err)
		}
		if got := readWithin(t, server); !bytes.Equal(got, msg) {
			t.Fatalf("packet %d: got %v", i, got)
		}
	}
}

// TestMaskRoundTrip checks the mask hides the payload on the wire and both ends read it back
func TestMaskRoundTrip(t *testing.T) {
	rawA, rawB := peer.NewSimPair("t", peer.LinkProfile{MTU: 1400}, peer.LinkProfile{MTU: 1400}, 3)
	defer rawA.Close()

	var wire []byte
	a, _ := (&MaskHandler{}).Wrap(context.Background(), Client, &captureWrites{Peer: rawA, tap: func(b []byte) { wire = append([]byte(nil), b...) }})
	b, _ := (&MaskHandler{}).Wrap(context.Background(), Server, rawB)

	payload := bytes.Repeat([]byte("TRNBL"), 40)
	if _, err := a.WritePacket(payload); err != nil {
		t.Fatal(err)
	}
	if got := readWithin(t, b); !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	if len(wire) != len(payload) || bytes.Contains(wire, []byte("TRNBL")) {
		t.Fatalf("wire packet %q", wire[:20])
	}
	if !bytes.Equal(payload[:5], []byte("TRNBL")) {
		t.Fatal("caller's packet was modified")
	}
}
