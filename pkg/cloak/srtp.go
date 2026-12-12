package cloak

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"os"
	"sync"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/theairblow/turnable/pkg/peer"
)

// RTP framing and handshake parameters of the srtp cloak
const (
	rtpHeaderLen   = 12               // fixed RTP header without CSRCs or extensions
	rtpVersion     = 2 << 6           // version bits of the first header byte
	rtpPayloadType = 100              // dynamic payload type, as WebRTC uses for VP8
	rtpFrameTicks  = 90000 / 30       // 90 kHz clock ticks per frame at 30 fps
	rtpFrameTime   = time.Second / 30 // wall time per frame at 30 fps
	srtpTagLen     = 10               // HMAC-SHA1-80 authentication tag
	srtpKeyLen     = 16               // AES-128 master key
	srtpSaltLen    = 14               // master salt
	srtpLabelEnc   = 0x00             // RFC 3711 key derivation label of the encryption key
	srtpLabelAuth  = 0x01             // RFC 3711 key derivation label of the authentication key
	srtpLabelSalt  = 0x02             // RFC 3711 key derivation label of the encryption salt
	srtpExporter   = "EXTRACTOR-dtls_srtp"
	handshakeTime  = 15 * time.Second // time allowed for the DTLS handshake
	readHeadroom   = 64               // spare bytes in the read buffer beyond a full packet
	queueLen       = 1024             // packets queued per class between the reader and consumers
)

// SRTPHandler represents a cloak that runs a DTLS-SRTP handshake and carries packets as WebRTC video SRTP
type SRTPHandler struct{}

// ID returns the unique ID of this handler
func (S *SRTPHandler) ID() string {
	return "srtp"
}

// Overhead returns the RTP header and authentication tag size
func (S *SRTPHandler) Overhead() int {
	return rtpHeaderLen + srtpTagLen
}

// Wrap performs the DTLS-SRTP handshake over the peer, then carries its packets as SRTP
//
// Every payload is masked with SRTP's AES-CM keystream and authenticated with its HMAC-SHA1-80 tag.
func (S *SRTPHandler) Wrap(ctx context.Context, side Side, p peer.Peer) (peer.Peer, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTime)
	defer cancel()

	var seed [10]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	ssrc := binary.BigEndian.Uint32(seed[:4])
	if ssrc == 0 {
		ssrc = 1
	}

	s := &srtpPeer{
		Peer:    p,
		ssrc:    ssrc,
		seq:     binary.BigEndian.Uint16(seed[4:6]),
		tsBase:  binary.BigEndian.Uint32(seed[6:10]),
		start:   time.Now(),
		rtp:     make(chan []byte, queueLen),
		done:    make(chan struct{}),
		sendBuf: make([]byte, p.MTU()),
	}
	s.pipe = newDTLSPipe(p, p.RemoteAddr())
	go s.readLoop()

	if err := s.handshake(ctx, side); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("srtp handshake: %w", err)
	}
	return s, nil
}

// srtpPeer adds SRTP framing to outgoing packets and strips it from incoming ones
type srtpPeer struct {
	peer.Peer

	ssrc   uint32    // synchronization source of this stream
	tsBase uint32    // random RTP timestamp origin
	start  time.Time // stream start, the timestamp clock runs from here

	pipe *dtlsPipe  // carries the DTLS records
	dtls *dtls.Conn // DTLS session that negotiated the SRTP keys, kept open like a call's

	rtp       chan []byte   // RTP-class packets from the reader
	done      chan struct{} // closed when the reader stops
	closeOnce sync.Once     // guards Close

	readMu  sync.Mutex // serializes reads and guards the receive state
	recvKS  keystream  // unmasks incoming payloads
	recvMAC hash.Hash  // verifies incoming tags
	recvRoc uint32     // rollover counter of the remote stream
	recvSeq uint16     // highest sequence number received
	recvAny bool       // a packet has been accepted

	writeMu sync.Mutex // guards the send state
	sendKS  keystream  // masks outgoing payloads
	sendMAC hash.Hash  // signs outgoing packets
	roc     uint32     // rollover counter of this stream
	seq     uint16     // next RTP sequence number
	sendBuf []byte     // holds the framed packet being sent
}

// readLoop sorts incoming packets into DTLS records and RTP packets
func (s *srtpPeer) readLoop() {
	defer close(s.done)

	buf := make([]byte, max(s.Peer.MTU()+readHeadroom, 2048))
	for {
		n, err := s.Peer.ReadPacket(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}

		pkt := append([]byte(nil), buf[:n]...)
		switch {
		case buf[0] >= 20 && buf[0] <= 63: // DTLS record
			select {
			case s.pipe.in <- pkt:
			default:
			}
		case buf[0] >= 128 && buf[0] <= 191: // RTP
			select {
			case s.rtp <- pkt:
			default:
			}
		}
	}
}

// handshake runs DTLS with the use_srtp extension and derives the packet authentication keys
func (s *srtpPeer) handshake(ctx context.Context, side Side) error {
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		return err
	}

	var conn *dtls.Conn
	if side == Server {
		conn, err = dtls.ServerWithOptions(s.pipe, s.pipe.remote,
			dtls.WithCertificates(cert),
			dtls.WithClientAuth(dtls.RequireAnyClientCert),
			dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret),
			dtls.WithSRTPProtectionProfiles(dtls.SRTP_AES128_CM_HMAC_SHA1_80),
			dtls.WithMTU(s.Peer.MTU()),
		)
	} else {
		conn, err = dtls.ClientWithOptions(s.pipe, s.pipe.remote,
			dtls.WithCertificates(cert),
			dtls.WithInsecureSkipVerify(true), // the session layer authenticates the server, not DTLS
			dtls.WithExtendedMasterSecret(dtls.RequireExtendedMasterSecret),
			dtls.WithSRTPProtectionProfiles(dtls.SRTP_AES128_CM_HMAC_SHA1_80),
			dtls.WithMTU(s.Peer.MTU()),
		)
	}
	if err != nil {
		return err
	}
	s.dtls = conn

	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}

	state, ok := conn.ConnectionState()
	if !ok {
		return errors.New("no connection state")
	}
	km, err := state.ExportKeyingMaterial(srtpExporter, nil, 2*(srtpKeyLen+srtpSaltLen))
	if err != nil {
		return err
	}

	// RFC 5764 layout: client key, server key, client salt, server salt
	clientKey, serverKey := km[:srtpKeyLen], km[srtpKeyLen:2*srtpKeyLen]
	clientSalt, serverSalt := km[2*srtpKeyLen:2*srtpKeyLen+srtpSaltLen], km[2*srtpKeyLen+srtpSaltLen:]

	sendKey, sendSalt, recvKey, recvSalt := clientKey, clientSalt, serverKey, serverSalt
	if side == Server {
		sendKey, sendSalt, recvKey, recvSalt = serverKey, serverSalt, clientKey, clientSalt
	}

	if s.sendKS, s.sendMAC, err = newSRTPKeys(sendKey, sendSalt); err != nil {
		return err
	}
	s.recvKS, s.recvMAC, err = newSRTPKeys(recvKey, recvSalt)
	return err
}

// keystream is the SRTP AES-CM keystream generator of one direction
type keystream struct {
	block cipher.Block
	salt  [aes.BlockSize]byte // session salt, left aligned as RFC 3711 section 4.1.1 shifts it
}

// newSRTPKeys derives the session keys of one direction from its master key and salt
func newSRTPKeys(masterKey, masterSalt []byte) (keystream, hash.Hash, error) {
	encKey, err := deriveKey(masterKey, masterSalt, srtpLabelEnc, srtpKeyLen)
	if err != nil {
		return keystream{}, nil, err
	}
	salt, err := deriveKey(masterKey, masterSalt, srtpLabelSalt, srtpSaltLen)
	if err != nil {
		return keystream{}, nil, err
	}
	authKey, err := deriveKey(masterKey, masterSalt, srtpLabelAuth, sha1.Size)
	if err != nil {
		return keystream{}, nil, err
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return keystream{}, nil, err
	}
	ks := keystream{block: block}
	copy(ks.salt[:], salt)
	return ks, hmac.New(sha1.New, authKey), nil
}

// deriveKey derives n bytes of a session key from a master key and salt as RFC 3711 section 4.3 describes
func deriveKey(masterKey, masterSalt []byte, label byte, n int) ([]byte, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}

	var iv [aes.BlockSize]byte
	copy(iv[:srtpSaltLen], masterSalt)
	iv[7] ^= label

	out := make([]byte, 0, n+aes.BlockSize)
	for i := 0; len(out) < n; i++ {
		binary.BigEndian.PutUint16(iv[14:], uint16(i))
		var blk [aes.BlockSize]byte
		block.Encrypt(blk[:], iv[:])
		out = append(out, blk[:]...)
	}
	return out[:n], nil
}

// xor masks or unmasks src into dst with the keystream of the packet at the given index (RFC 3711 section 4.1.1)
func (k *keystream) xor(dst, src []byte, ssrc, roc uint32, seq uint16) {
	iv := k.salt
	var x [aes.BlockSize]byte
	binary.BigEndian.PutUint32(x[4:], ssrc)
	binary.BigEndian.PutUint32(x[8:], roc)
	binary.BigEndian.PutUint16(x[12:], seq)
	for i := range iv {
		iv[i] ^= x[i]
	}

	var blk [aes.BlockSize]byte
	for off, ctr := 0, uint16(0); off < len(src); off, ctr = off+aes.BlockSize, ctr+1 {
		binary.BigEndian.PutUint16(iv[14:], ctr)
		k.block.Encrypt(blk[:], iv[:])
		end := min(off+aes.BlockSize, len(src))
		for i := off; i < end; i++ {
			dst[i] = src[i] ^ blk[i-off]
		}
	}
}

// tag computes the authentication tag of a packet for a rollover counter
func tag(mac hash.Hash, pkt []byte, roc uint32) []byte {
	var r [4]byte
	binary.BigEndian.PutUint32(r[:], roc)
	mac.Reset()
	mac.Write(pkt)
	mac.Write(r[:])
	return mac.Sum(nil)[:srtpTagLen]
}

// ReadPacket reads the next authentic SRTP packet and returns its payload, skipping anything else
func (s *srtpPeer) ReadPacket(b []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		var pkt []byte
		select {
		case pkt = <-s.rtp:
		case <-s.done:
			return 0, peer.ErrClosed
		}

		end := len(pkt) - srtpTagLen
		if end < rtpHeaderLen || pkt[0] != rtpVersion || pkt[1]&0x7f != rtpPayloadType {
			continue
		}

		seq := binary.BigEndian.Uint16(pkt[2:4])
		roc := s.estimateROC(seq)
		if !hmac.Equal(tag(s.recvMAC, pkt[:end], roc), pkt[end:]) {
			continue
		}
		s.accept(seq, roc)

		n := min(len(b), end-rtpHeaderLen)
		s.recvKS.xor(b[:n], pkt[rtpHeaderLen:rtpHeaderLen+n], binary.BigEndian.Uint32(pkt[8:12]), roc, seq)
		return n, nil
	}
}

// estimateROC guesses the rollover counter of an incoming sequence number as RFC 3711 appendix A describes
func (s *srtpPeer) estimateROC(seq uint16) uint32 {
	if !s.recvAny {
		return 0
	}
	if s.recvSeq < 1<<15 {
		if int(seq)-int(s.recvSeq) > 1<<15 {
			return s.recvRoc - 1
		}
		return s.recvRoc
	}
	if int(s.recvSeq)-1<<15 > int(seq) {
		return s.recvRoc + 1
	}
	return s.recvRoc
}

// accept records an authenticated packet's position in the stream
func (s *srtpPeer) accept(seq uint16, roc uint32) {
	switch {
	case !s.recvAny, roc > s.recvRoc, roc == s.recvRoc && seq > s.recvSeq:
		s.recvAny, s.recvRoc, s.recvSeq = true, roc, seq
	}
}

// WritePacket frames the packet as SRTP and sends it
func (s *srtpPeer) WritePacket(b []byte) (int, error) {
	if len(b) > s.MTU() {
		return 0, errors.New("packet exceeds the srtp cloak MTU")
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	// Packets sent within one frame interval share a timestamp, like the slices of a video frame
	frames := uint32(time.Since(s.start) / rtpFrameTime)

	end := rtpHeaderLen + len(b)
	buf := s.sendBuf[:end]
	buf[0] = rtpVersion
	buf[1] = rtpPayloadType
	binary.BigEndian.PutUint16(buf[2:], s.seq)
	binary.BigEndian.PutUint32(buf[4:], s.tsBase+frames*rtpFrameTicks)
	binary.BigEndian.PutUint32(buf[8:], s.ssrc)
	s.sendKS.xor(buf[rtpHeaderLen:], b, s.ssrc, s.roc, s.seq)
	buf = append(buf, tag(s.sendMAC, buf, s.roc)...)

	s.seq++
	if s.seq == 0 {
		s.roc++
	}

	if _, err := s.Peer.WritePacket(buf); err != nil {
		return 0, err
	}
	return len(b), nil
}

// MTU returns the payload left after the RTP header and tag
func (s *srtpPeer) MTU() int { return s.Peer.MTU() - rtpHeaderLen - srtpTagLen }

// Overhead returns the RTP header and tag size
func (s *srtpPeer) Overhead() int { return rtpHeaderLen + srtpTagLen }

// Close ends the DTLS session and closes the peer
func (s *srtpPeer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if s.dtls != nil {
			_ = s.dtls.Close()
		}
		s.pipe.close()
		err = s.Peer.Close()
	})
	return err
}

// dtlsPipe adapts a peer's DTLS records into a net.PacketConn for the DTLS stack
type dtlsPipe struct {
	out    peer.Peer     // sends records
	remote net.Addr      // the only remote address
	in     chan []byte   // records from the reader
	closed chan struct{} // closed by close
	once   sync.Once     // guards close

	mu       sync.Mutex    // guards the deadline
	deadline time.Time     // read deadline, zero for none
	wake     chan struct{} // closed when the deadline changes
}

// newDTLSPipe creates a pipe writing through p
func newDTLSPipe(p peer.Peer, remote net.Addr) *dtlsPipe {
	return &dtlsPipe{out: p, remote: remote, in: make(chan []byte, 64), closed: make(chan struct{}), wake: make(chan struct{})}
}

// ReadFrom returns the next DTLS record
func (d *dtlsPipe) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		d.mu.Lock()
		deadline, wake := d.deadline, d.wake
		d.mu.Unlock()

		var expired <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			expired = timer.C
		}

		select {
		case pkt := <-d.in:
			stopTimer(timer)
			return copy(b, pkt), d.remote, nil
		case <-d.closed:
			stopTimer(timer)
			return 0, nil, net.ErrClosed
		case <-wake:
			stopTimer(timer)
		case <-expired:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

// stopTimer stops a timer that may be nil
func stopTimer(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

// WriteTo sends a DTLS record to the peer
func (d *dtlsPipe) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-d.closed:
		return 0, net.ErrClosed
	default:
	}
	return d.out.WritePacket(b)
}

// close fails pending and future reads, the peer stays open
func (d *dtlsPipe) close() { d.once.Do(func() { close(d.closed) }) }

// Close ends the pipe, the peer is closed by its owner
func (d *dtlsPipe) Close() error {
	d.close()
	return nil
}

// LocalAddr returns the remote address, the peer exposes no local one
func (d *dtlsPipe) LocalAddr() net.Addr { return d.remote }

// SetDeadline sets the read deadline
func (d *dtlsPipe) SetDeadline(t time.Time) error { return d.SetReadDeadline(t) }

// SetReadDeadline sets the read deadline and wakes blocked reads to re-check it
func (d *dtlsPipe) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.deadline = t
	close(d.wake)
	d.wake = make(chan struct{})
	d.mu.Unlock()
	return nil
}

// SetWriteDeadline does nothing, packet writes do not block
func (d *dtlsPipe) SetWriteDeadline(time.Time) error { return nil }
