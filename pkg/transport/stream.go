package transport

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// Stream buffer sizes
const (
	streamWindow     = 4 << 20               // receive window advertised per stream
	sendBufferMax    = 1 << 20               // most unsent bytes one stream may queue
	sendBufferMin    = 16 << 10              // fewest unsent bytes a stream may queue, so slow paths still make progress
	sendQueueDelay   = 80 * time.Millisecond // queueing delay the unsent data of all streams may add
	smallDatagramMax = 256                   // datagrams at or below this size (ACKs, pings, handshakes) get extra queue headroom
	datagramBuffer   = 512                   // received datagrams waiting to be read
	heldMax          = 1024                  // out-of-order datagrams held before forcing a flush
	maxStreams       = 4096                  // streams the remote side may have open at once
)

// heldDatagram is an out-of-order datagram waiting for a gap to fill
type heldDatagram struct {
	data []byte
	at   time.Time
}

// ErrReset is returned by operations on a stream the remote side aborted
var ErrReset = errors.New("stream reset by remote")

// Stream is either a reliable byte stream or an unreliable, reordered datagram channel
type Stream struct {
	c     *Conn
	id    uint32
	route byte
	dgram bool
	cond  *sync.Cond // signaled on any state change, uses c.mu

	// reliable send side
	unsent  []byte
	sendOff uint64 // stream offset of unsent[0]
	peerMax uint64 // highest offset the peer accepts
	closed  bool   // closed locally
	wclosed bool   // sending finished, the stream can still be read
	finSent bool

	// reliable receive side
	recvNext   uint64
	segments   map[uint64][]byte
	readBuf    []byte
	finAt      int64 // final offset, -1 until known
	consumed   uint64
	advertised uint64

	// datagram side
	sendSeq  uint32
	recvSeq  uint32
	seqInit  bool
	held     map[uint32]heldDatagram
	heldAt   time.Time
	ready    [][]byte
	lastSeen time.Time

	reset bool

	readDeadline time.Time
	deadlineTmr  *time.Timer
}

// newStream builds a stream registered on the connection, which must be locked
func (c *Conn) newStream(id uint32, route byte, dgram bool) *Stream {
	st := &Stream{
		c:          c,
		id:         id,
		route:      route,
		dgram:      dgram,
		cond:       sync.NewCond(&c.mu),
		peerMax:    streamWindow,
		advertised: streamWindow,
		finAt:      -1,
		segments:   map[uint64][]byte{},
		held:       map[uint32]heldDatagram{},
		lastSeen:   time.Now(),
	}
	c.streams[id] = st
	c.order = append(c.order, id)
	return st
}

// OpenStream opens a reliable stream to the given route
func (c *Conn) OpenStream(route byte) (*Stream, error) {
	return c.open(route, false)
}

// OpenDatagram opens an unreliable datagram channel to the given route
func (c *Conn) OpenDatagram(route byte) (*Stream, error) {
	return c.open(route, true)
}

// open registers a new outgoing stream
func (c *Conn) open(route byte, dgram bool) (*Stream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return nil, ErrClosed
	default:
	}
	id := c.nextID
	c.nextID++
	return c.newStream(id, route, dgram), nil
}

// Accept waits for a stream opened by the remote side
func (c *Conn) Accept() (*Stream, error) {
	select {
	case st := <-c.accept:
		return st, nil
	case <-c.done:
		return nil, ErrClosed
	}
}

// stream finds a stream, creating it when the remote side opens one
func (c *Conn) stream(id uint32, route byte, dgram bool) *Stream {
	if st := c.streams[id]; st != nil {
		if st.dgram != dgram {
			return nil
		}
		return st
	}
	if c.client {
		return nil
	}
	if _, closed := c.gone[id]; closed {
		return nil
	}
	if len(c.streams) >= maxStreams {
		c.log.Warn("too many streams, resetting stream", "stream", id)
		c.ctrl = append(c.ctrl, frame{typ: frameReset, stream: id})
		c.notify()
		return nil
	}
	st := c.newStream(id, route, dgram)
	select {
	case c.accept <- st:
		return st
	default:
		c.log.Warn("accept queue full, resetting stream", "stream", id)
		c.resetStream(st)
		return nil
	}
}

// removeStream forgets a stream and wakes anyone blocked on it
func (c *Conn) removeStream(st *Stream) {
	if c.streams[st.id] == st {
		delete(c.streams, st.id)
		c.gone[st.id] = time.Now()
	}
	st.cond.Broadcast()
}

// resetStream aborts a stream and tells the remote side
func (c *Conn) resetStream(st *Stream) {
	st.reset = true
	c.ctrl = append(c.ctrl, frame{typ: frameReset, stream: st.id})
	c.removeStream(st)
	c.notify()
}

// terminate wakes everything blocked on a stream of a closing connection
func (st *Stream) terminate() {
	st.reset = true
	st.cond.Broadcast()
}

// Route returns the route index the stream was opened for
func (st *Stream) Route() byte { return st.route }

// Datagram reports whether this is an unreliable datagram channel
func (st *Stream) Datagram() bool { return st.dgram }

// sendable reports whether the stream has data or a FIN the peer window allows sending
func (st *Stream) sendable() bool {
	if st.dgram || st.reset {
		return false
	}
	if len(st.unsent) > 0 && st.sendOff < st.peerMax {
		return true
	}
	return (st.closed || st.wclosed) && !st.finSent
}

// nextFrame takes up to n bytes of unsent data as a frame
func (st *Stream) nextFrame(n int) (frame, bool) {
	allowed := int(min(uint64(n), st.peerMax-min(st.sendOff, st.peerMax), uint64(len(st.unsent))))
	fin := (st.closed || st.wclosed) && allowed == len(st.unsent)
	if allowed == 0 && !fin {
		return frame{}, false
	}
	f := frame{typ: frameStream, stream: st.id, route: st.route, off: st.sendOff, fin: fin}
	f.data = append([]byte(nil), st.unsent[:allowed]...)
	st.unsent = st.unsent[allowed:]
	st.sendOff += uint64(allowed)
	if fin {
		st.finSent = true
		st.maybeDone()
	}
	st.cond.Broadcast()
	return f, true
}

// onData stores received stream data and makes the in-order prefix readable
func (st *Stream) onData(off uint64, data []byte, fin bool) {
	if off+uint64(len(data)) > st.advertised {
		// the remote side sent past the window it was given
		st.c.resetStream(st)
		return
	}

	if fin {
		st.finAt = int64(off) + int64(len(data))
	}
	end := off + uint64(len(data))
	if end > st.recvNext && len(data) > 0 {
		if off < st.recvNext {
			data = data[st.recvNext-off:]
			off = st.recvNext
		}
		if _, dup := st.segments[off]; !dup {
			st.segments[off] = append([]byte(nil), data...)
		}
	}
	for {
		seg, ok := st.segments[st.recvNext]
		if !ok {
			break
		}
		delete(st.segments, st.recvNext)
		st.readBuf = append(st.readBuf, seg...)
		st.recvNext += uint64(len(seg))
	}
	st.maybeDone()
	st.cond.Broadcast()
}

// remoteFinished reports whether everything up to the remote FIN was received
func (st *Stream) remoteFinished() bool {
	return st.finAt >= 0 && st.recvNext >= uint64(st.finAt)
}

// maybeDone forgets the stream once both directions finished
func (st *Stream) maybeDone() {
	if st.finSent && st.remoteFinished() {
		st.c.removeStream(st)
	}
}

// onDatagram reorders a received datagram, delivering late arrivals immediately instead of dropping them
func (st *Stream) onDatagram(seq uint32, data []byte, now time.Time) {
	st.lastSeen = now
	if !st.seqInit {
		st.recvSeq, st.seqInit = seq, true
	}
	if int32(seq-st.recvSeq) < 0 {
		// Reordered past the hold window: deliver immediately rather than turning reordering into loss
		st.deliver(append([]byte(nil), data...))
		return
	}
	if seq != st.recvSeq {
		if _, dup := st.held[seq]; !dup {
			st.held[seq] = heldDatagram{data: append([]byte(nil), data...), at: now}
			if st.heldAt.IsZero() {
				st.heldAt = now
			}
		}
		if len(st.held) >= heldMax {
			st.skipGap()
		}
		return
	}
	st.deliver(append([]byte(nil), data...))
	st.recvSeq++
	st.drainHeld()
}

// drainHeld delivers held datagrams that became in-order and updates heldAt to the oldest remaining entry
func (st *Stream) drainHeld() {
	for {
		d, ok := st.held[st.recvSeq]
		if !ok {
			break
		}
		delete(st.held, st.recvSeq)
		st.deliver(d.data)
		st.recvSeq++
	}
	if len(st.held) == 0 {
		st.heldAt = time.Time{}
		return
	}
	var oldest time.Time
	for _, h := range st.held {
		if oldest.IsZero() || h.at.Before(oldest) {
			oldest = h.at
		}
	}
	st.heldAt = oldest
}

// skipGap gives up on missing datagrams and resumes at the oldest held one
func (st *Stream) skipGap() {
	first := true
	var lowest uint32
	for seq := range st.held {
		if first || int32(seq-lowest) < 0 {
			lowest, first = seq, false
		}
	}
	if first {
		return
	}
	st.recvSeq = lowest
	st.drainHeld()
}

// flushHeld skips a gap that waited longer than hold, returning the time left on the current gap
func (st *Stream) flushHeld(now time.Time, hold time.Duration) (time.Duration, bool) {
	if st.heldAt.IsZero() {
		return 0, false
	}
	if wait := hold - now.Sub(st.heldAt); wait > 0 {
		return wait, true
	}
	st.skipGap()
	if st.heldAt.IsZero() {
		return 0, false
	}
	return hold, true
}

// deliver queues an in-order datagram for reading, dropping the oldest when the reader lags
func (st *Stream) deliver(d []byte) {
	if len(st.ready) >= datagramBuffer {
		st.ready = st.ready[1:]
	}
	st.ready = append(st.ready, d)
	st.cond.Broadcast()
}

// Read reads stream bytes, or exactly one datagram for datagram channels
func (st *Stream) Read(p []byte) (int, error) {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()

	for {
		if st.dgram && len(st.ready) > 0 {
			n := copy(p, st.ready[0])
			st.ready = st.ready[1:]
			return n, nil
		}
		if !st.dgram && len(st.readBuf) > 0 {
			n := copy(p, st.readBuf)
			st.readBuf = st.readBuf[n:]
			st.consumed += uint64(n)
			if st.consumed+streamWindow/2 > st.advertised {
				st.advertised = st.consumed + streamWindow
				c.ctrl = append(c.ctrl, frame{typ: frameWindow, stream: st.id, off: st.advertised})
				c.notify()
			}
			return n, nil
		}
		if !st.dgram && st.remoteFinished() {
			return 0, io.EOF
		}
		if st.reset {
			return 0, ErrReset
		}
		if st.closed {
			return 0, net.ErrClosed
		}
		if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		st.cond.Wait()
	}
}

// Write queues stream bytes, or sends p as one datagram for datagram channels
func (st *Stream) Write(p []byte) (int, error) {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()

	if st.reset {
		return 0, ErrReset
	}
	if st.closed || st.wclosed {
		return 0, net.ErrClosed
	}

	if st.dgram {
		if len(p) > c.maxDatagram() {
			return len(p), nil
		}
		f := frame{typ: frameDatagram, stream: st.id, route: st.route, data: append([]byte(nil), p...)}
		budget := max(c.queueBudget(), sendBufferMin)
		maxLen := datagramQueueMax
		if len(p) <= smallDatagramMax {
			budget *= 2
			maxLen += 64
		}
		if len(c.dgrams) > 0 && (len(c.dgrams) >= maxLen || c.dgramBytes+f.size() > budget) {
			return len(p), nil
		}
		c.dgramBytes += f.size()
		c.dgrams = append(c.dgrams, f)
		c.notify()
		return len(p), nil
	}

	written := 0
	for written < len(p) {
		for len(st.unsent) >= c.streamBuffer() && !st.reset && !st.closed && !st.wclosed {
			st.cond.Wait()
		}
		if st.reset {
			return written, ErrReset
		}
		if st.closed || st.wclosed {
			return written, net.ErrClosed
		}
		n := min(len(p)-written, c.streamBuffer()-len(st.unsent))
		st.unsent = append(st.unsent, p[written:written+n]...)
		written += n
		c.notify()
	}
	return written, nil
}

// maxDatagram is the largest datagram that fits every live path, the conn must be locked
func (c *Conn) maxDatagram() int {
	m := 0
	for _, p := range c.paths {
		n := p.link.MaxPayload() - DatagramOverhead
		if m == 0 || n < m {
			m = n
		}
	}
	if m == 0 {
		m = 1200
	}
	return m
}

// Close finishes the stream gracefully, datagram channels are reset since they carry no FIN
func (st *Stream) Close() error {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if st.closed {
		return nil
	}
	st.closed = true
	if st.dgram {
		if !st.reset {
			c.resetStream(st)
		}
		return nil
	}
	if st.reset {
		return nil
	}
	if !st.remoteFinished() && len(st.readBuf) > 0 {
		// unread data means the local reader gave up, so abort instead of finishing
		c.resetStream(st)
		return nil
	}
	st.maybeDone()
	st.cond.Broadcast()
	c.notify()
	return nil
}

// CloseWrite finishes the sending side while the stream stays readable until the remote side finishes too
func (st *Stream) CloseWrite() error {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()

	if st.dgram {
		return errors.New("datagram channels have no half-close")
	}
	if st.closed || st.wclosed || st.reset {
		return nil
	}

	st.wclosed = true
	st.cond.Broadcast()
	c.notify()
	return nil
}

// LocalAddr names the stream
func (st *Stream) LocalAddr() net.Addr { return streamAddr(st.id) }

// RemoteAddr names the stream
func (st *Stream) RemoteAddr() net.Addr { return streamAddr(st.id) }

// SetDeadline sets the read deadline, writes never time out
func (st *Stream) SetDeadline(t time.Time) error { return st.SetReadDeadline(t) }

// SetReadDeadline makes blocked and future reads fail once t passes
func (st *Stream) SetReadDeadline(t time.Time) error {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	st.readDeadline = t
	if st.deadlineTmr != nil {
		st.deadlineTmr.Stop()
	}
	if !t.IsZero() {
		st.deadlineTmr = time.AfterFunc(time.Until(t), func() {
			c.mu.Lock()
			st.cond.Broadcast()
			c.mu.Unlock()
		})
	}
	st.cond.Broadcast()
	return nil
}

// SetWriteDeadline does nothing, writes never time out
func (st *Stream) SetWriteDeadline(time.Time) error { return nil }

// streamAddr names a stream as a net.Addr
type streamAddr uint32

// Network returns "turnable"
func (a streamAddr) Network() string { return "turnable" }

// String returns the stream ID
func (a streamAddr) String() string { return "stream/" + strconv.FormatUint(uint64(a), 10) }
