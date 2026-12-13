// Package transport spreads one session over many peers as reliable streams and ordered datagrams.
package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/theairblow/turnable/pkg/signal"
)

// ErrClosed is returned by operations on a closed transport
var ErrClosed = errors.New("transport closed")

// Queue limits
const (
	datagramQueueMax = 512             // queued outgoing datagrams before the oldest is dropped
	acceptQueue      = 64              // streams waiting to be accepted
	closedStreamTTL  = 2 * time.Minute // how long late frames of a closed stream are ignored
	spuriousLossTTL  = 5 * time.Second // how long declared-lost packet numbers are kept to spot reordering
	maxLoopWait      = 5 * time.Millisecond
	ackPathSlack     = 5 * time.Millisecond // extra RTT beyond 1.5x the lowest at which a path still carries acks
)

// lostRecord tracks a recently declared-lost packet to detect spurious loss caused by reordering
type lostRecord struct {
	path    *path
	pathSeq uint64
	at      time.Time
}

// Conn aggregates every link of a signaling session into one multiplexed connection
type Conn struct {
	s      *signal.Session
	client bool
	log    *slog.Logger

	mu    sync.Mutex
	paths map[int]*path

	nextPN   uint32
	ackRR    int // rotation counter of ack-only packets
	sent     map[uint32]*sentPacket
	spurious map[uint32]lostRecord // recently declared-lost packets, for spurious-loss detection

	recv       rangeSet
	recvAt     time.Time // when the largest packet number was received
	ackPending int       // ack-eliciting packets received since the last ack
	ackDue     time.Time

	ctrl       []frame // retransmissions and control frames, sent before new data
	dgrams     []frame
	dgramBytes int // encoded size of dgrams
	streams    map[uint32]*Stream
	order      []uint32 // round-robin order of streams with data
	rr         int
	gone       map[uint32]time.Time // recently closed stream IDs
	nextID     uint32

	accept chan *Stream
	wake   chan struct{}
	done   chan struct{}
	once   sync.Once
}

// New creates a transport over a session and starts sending, the client side opens streams
func New(s *signal.Session, log *slog.Logger) *Conn {
	if log == nil {
		log = slog.Default()
	}
	c := &Conn{
		s:        s,
		client:   s.IsClient(),
		log:      log,
		paths:    map[int]*path{},
		sent:     map[uint32]*sentPacket{},
		spurious: map[uint32]lostRecord{},
		streams:  map[uint32]*Stream{},
		gone:     map[uint32]time.Time{},
		nextID:   1,
		accept:   make(chan *Stream, acceptQueue),
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	s.Handle(signal.NSTransport, c.receive)
	s.SetObserver(c)
	go c.sendLoop()
	if log.Enabled(context.Background(), slog.LevelDebug) {
		go c.statsLoop()
	}
	go func() {
		select {
		case <-s.Done():
			_ = c.Close()
		case <-c.done:
		}
	}()
	return c
}

// Done is closed once the transport closes
func (c *Conn) Done() <-chan struct{} { return c.done }

// Paths returns the number of live paths
func (c *Conn) Paths() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.paths)
}

// Close closes every stream and stops the transport, leaving the session to its owner
func (c *Conn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.mu.Lock()
		for _, st := range c.streams {
			st.terminate()
		}
		c.streams = map[uint32]*Stream{}
		c.mu.Unlock()
	})
	return nil
}

// LinkAdded starts using a new link
func (c *Conn) LinkAdded(l *signal.Link) {
	c.mu.Lock()
	c.paths[l.ID] = newPath(l)
	c.mu.Unlock()
	c.log.Debug("path added", "link", l.ID, "paths", c.Paths())
	c.notify()
}

// LinkRemoved stops using a link and resends whatever was in flight on it
func (c *Conn) LinkRemoved(l *signal.Link) {
	c.mu.Lock()
	if p, ok := c.paths[l.ID]; ok {
		delete(c.paths, l.ID)
		for _, sp := range p.sent {
			if !sp.done {
				sp.done = true
				delete(c.sent, sp.pn)
				c.requeue(sp)
			}
		}
	}
	n := len(c.paths)
	c.mu.Unlock()
	c.log.Debug("path removed", "link", l.ID, "paths", n)
	c.notify()
}

// statsLoop logs the state of every path and the queues once a second at debug level
func (c *Conn) statsLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
		}
		c.mu.Lock()
		var unsent, waiting, readable int
		for _, st := range c.streams {
			unsent += len(st.unsent)
			waiting += len(st.segments)
			readable += len(st.readBuf)
		}
		c.log.Debug("transport stats", "paths", len(c.paths), "unsent", unsent, "retransmit_queue", len(c.ctrl),
			"datagram_queue", len(c.dgrams), "out_of_order_segments", waiting, "readable", readable)
		for _, p := range c.paths {
			c.log.Debug("path stats", "link", p.link.ID, "srtt", p.srtt, "minrtt", p.minRTT, "bw", int(p.bw), "rate", int(p.rate()),
				"cwnd", p.cwnd(), "inflight", p.inflight, "sent", p.nextSeq, "lost", p.lostTotal, "pto", p.ptoCount, "startup", p.startup)
		}
		c.mu.Unlock()
	}
}

// notify wakes the send loop
func (c *Conn) notify() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// sendLoop builds and sends packets whenever there is something to send and a path allows it
func (c *Conn) sendLoop() {
	timer := time.NewTimer(maxLoopWait)
	defer timer.Stop()
	for {
		c.mu.Lock()
		wait := c.flush(time.Now())
		c.mu.Unlock()

		timer.Reset(wait)
		select {
		case <-c.done:
			return
		case <-c.wake:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
		}
	}
}

// flush runs timers and sends everything that may be sent now, returning how long to sleep
func (c *Conn) flush(now time.Time) time.Duration {
	wait := time.Second
	shorten := func(d time.Duration) {
		if d < wait {
			wait = max(d, 100*time.Microsecond)
		}
	}

	for _, p := range c.paths {
		if !p.probeRTTUntil.IsZero() && !now.Before(p.probeRTTUntil) {
			p.endProbeRTT(now)
		}
		c.detectLoss(p, now)
		if !p.ptoDeadline.IsZero() {
			if !now.Before(p.ptoDeadline) {
				c.onPTO(p, now)
			}
			if !p.ptoDeadline.IsZero() {
				shorten(p.ptoDeadline.Sub(now))
			}
		}
		if len(p.sent) > 0 {
			shorten(maxLoopWait)
		}
	}
	if d, ok := c.flushReorder(now); ok {
		shorten(d)
	}
	c.pruneGone(now)

	for {
		if !c.hasData() {
			break
		}
		p := c.pickPath(now)
		if p == nil {
			if d, ok := c.nextPathReady(now); ok {
				shorten(d)
			}
			break
		}
		c.sendPacket(p, now, true)
	}
	if !c.hasData() {
		for _, p := range c.paths {
			p.markAppLimited()
		}
	}

	if c.ackPending > 0 {
		if c.ackPending >= 2 || !now.Before(c.ackDue) {
			if p := c.ackPath(); p != nil {
				c.sendPacket(p, now, false)
			}
		} else {
			shorten(c.ackDue.Sub(now))
		}
	}

	for _, p := range c.paths {
		if now.Sub(p.lastSend) >= pingInterval {
			c.ctrlPing(p, now)
		}
		shorten(pingInterval - now.Sub(p.lastSend))
	}
	return wait
}

// hasData reports whether any frame is waiting to be sent
func (c *Conn) hasData() bool {
	if len(c.ctrl) > 0 || len(c.dgrams) > 0 {
		return true
	}
	for _, id := range c.order {
		if st := c.streams[id]; st != nil && st.sendable() {
			return true
		}
	}
	return false
}

// queueBudget is how many bytes the paths drain within sendQueueDelay, the conn must be locked
func (c *Conn) queueBudget() int {
	var rate float64
	for _, p := range c.paths {
		rate += p.rate()
	}
	return int(rate * sendQueueDelay.Seconds())
}

// streamBuffer is how many unsent bytes one stream may queue, the conn must be locked
func (c *Conn) streamBuffer() int {
	share := c.queueBudget() / max(len(c.streams), 1)
	return min(max(share, sendBufferMin), sendBufferMax)
}

// pickPath chooses the ready path on which a full packet would arrive earliest
func (c *Conn) pickPath(now time.Time) *path {
	var best *path
	var bestETA time.Duration
	for _, p := range c.paths {
		size := p.link.MaxPayload()
		if !p.canSend(size) || p.pacerNext.After(now) {
			continue
		}
		eta := p.eta(now, size)
		if best == nil || eta < bestETA {
			best, bestETA = p, eta
		}
	}
	return best
}

// nextPathReady returns when some window-limited path's pacer frees up
func (c *Conn) nextPathReady(now time.Time) (time.Duration, bool) {
	var d time.Duration
	ok := false
	for _, p := range c.paths {
		if !p.canSend(p.link.MaxPayload()) {
			continue
		}
		w := p.pacerNext.Sub(now)
		if !ok || w < d {
			d, ok = w, true
		}
	}
	return d, ok
}

// ackPath rotates ack-only packets over the paths close to the lowest RTT, so no single policed path carries every ack
func (c *Conn) ackPath() *path {
	var lowest time.Duration
	for _, p := range c.paths {
		if lowest == 0 || p.srtt < lowest {
			lowest = p.srtt
		}
	}
	var near []*path
	for _, p := range c.paths {
		if p.srtt <= lowest*3/2+ackPathSlack {
			near = append(near, p)
		}
	}
	if len(near) == 0 {
		return nil
	}
	slices.SortFunc(near, func(a, b *path) int { return a.link.ID - b.link.ID })
	c.ackRR++
	return near[c.ackRR%len(near)]
}

// ctrlPing sends a lone ping on a quiet path to keep its RTT fresh and notice when it dies
func (c *Conn) ctrlPing(p *path, now time.Time) {
	c.transmit(p, now, []frame{{typ: framePing}})
}

// sendPacket fills one packet for a path, with data when withData is set
func (c *Conn) sendPacket(p *path, now time.Time, withData bool) {
	budget := p.link.MaxPayload() - packetHeaderSize
	var frames []frame

	if c.ackPending > 0 && len(c.recv.ranges) > 0 {
		ack := c.ackFrame(now)
		if ack.size() <= budget {
			frames = append(frames, ack)
			budget -= ack.size()
		}
	}

	if withData {
		frames, budget = c.takeCtrl(frames, budget)
		frames, budget = c.takeDatagrams(frames, budget)
		frames, _ = c.takeStreams(frames, budget)
	}
	if len(frames) == 0 {
		return
	}
	c.transmit(p, now, frames)
}

// ackFrame builds an ack of everything received and clears the pending ack state
func (c *Conn) ackFrame(now time.Time) frame {
	delay := now.Sub(c.recvAt) / (8 * time.Microsecond)
	if delay > 0xffff {
		delay = 0xffff
	}
	c.ackPending = 0
	c.ackDue = time.Time{}
	return frame{typ: frameAck, ranges: append([]ackRange(nil), c.recv.ranges...), delay: uint16(delay)}
}

// takeCtrl moves queued control frames and retransmissions into a packet
func (c *Conn) takeCtrl(frames []frame, budget int) ([]frame, int) {
	kept := c.ctrl[:0]
	for _, f := range c.ctrl {
		if f.typ == frameStream {
			if st := c.streams[f.stream]; st == nil || st.reset {
				continue
			}
		}
		if f.size() <= budget {
			frames = append(frames, f)
			budget -= f.size()
		} else {
			kept = append(kept, f)
		}
	}
	c.ctrl = kept
	return frames, budget
}

// takeDatagrams moves queued datagrams into a packet, assigning sequence numbers on transmit
func (c *Conn) takeDatagrams(frames []frame, budget int) ([]frame, int) {
	i := 0
	for ; i < len(c.dgrams) && c.dgrams[i].size() <= budget; i++ {
		f := c.dgrams[i]
		if st := c.streams[f.stream]; st != nil {
			f.seq = st.sendSeq
			st.sendSeq++
		}
		frames = append(frames, f)
		budget -= f.size()
	}
	for _, f := range c.dgrams[:i] {
		c.dgramBytes -= f.size()
	}
	c.dgrams = c.dgrams[i:]
	return frames, budget
}

// takeStreams fills the rest of a packet with stream data, round robin across streams
func (c *Conn) takeStreams(frames []frame, budget int) ([]frame, int) {
	n := len(c.order)
	for i := 0; i < n && budget > streamFrameHeader; i++ {
		idx := (c.rr + i) % n
		st := c.streams[c.order[idx]]
		if st == nil || !st.sendable() {
			continue
		}
		f, ok := st.nextFrame(budget - streamFrameHeader)
		if !ok {
			continue
		}
		frames = append(frames, f)
		budget -= f.size()
		c.rr = idx + 1
	}
	c.compactOrder()
	return frames, budget
}

// compactOrder drops streams that no longer exist from the round-robin order
func (c *Conn) compactOrder() {
	kept := c.order[:0]
	for _, id := range c.order {
		if c.streams[id] != nil {
			kept = append(kept, id)
		}
	}
	c.order = kept
	if c.rr >= len(c.order) {
		c.rr = 0
	}
}

// transmit numbers, encodes and sends a packet on a path
func (c *Conn) transmit(p *path, now time.Time, frames []frame) {
	pn := c.nextPN
	c.nextPN++

	buf := binary.BigEndian.AppendUint32(make([]byte, 0, p.link.MaxPayload()), pn)
	eliciting := false
	var keep []frame
	for i := range frames {
		buf = appendFrame(buf, &frames[i])
		if frames[i].ackEliciting() {
			eliciting = true
		}
		if frames[i].retransmittable() {
			keep = append(keep, frames[i])
		}
	}

	if err := p.link.Send(signal.NSTransport, pktData, buf); err != nil {
		c.log.Debug("path send failed", "link", p.link.ID, "error", err)
	}
	p.onSent(now, len(buf), eliciting)
	if !eliciting {
		return
	}

	sp := &sentPacket{pn: pn, path: p, pathSeq: p.nextSeq, sentAt: now, size: len(buf), frames: keep, delivered: p.delivered, deliveredTime: p.deliveredTime, appLimited: p.appLimited != 0}
	if len(p.sent) == 0 {
		// an idle path restarts its rate sample clock so idle time is not counted as slow delivery
		sp.deliveredTime = now
		p.deliveredTime = now
	}
	p.nextSeq++
	p.sent = append(p.sent, sp)
	c.sent[pn] = sp
}

// requeue schedules the retransmittable frames of a lost packet
func (c *Conn) requeue(sp *sentPacket) {
	c.ctrl = append(c.ctrl, sp.frames...)
}

// receive handles one transport packet from a link
func (c *Conn) receive(l *signal.Link, id byte, payload []byte) {
	if id != pktData || len(payload) < packetHeaderSize {
		return
	}
	pn := binary.BigEndian.Uint32(payload)
	frames, err := parseFrames(payload[packetHeaderSize:])
	if err != nil {
		c.log.Debug("dropping malformed transport packet", "error", err)
		return
	}

	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return
	default:
	}

	if !c.recv.add(pn) {
		return
	}
	if len(c.recv.ranges) > 0 && c.recv.ranges[0].hi == pn {
		c.recvAt = now
	}

	eliciting := false
	for i := range frames {
		f := &frames[i]
		if f.ackEliciting() {
			eliciting = true
		}
		switch f.typ {
		case frameAck:
			c.onAck(f, now)
		case frameStream:
			if st := c.stream(f.stream, f.route, false); st != nil {
				st.onData(f.off, f.data, f.fin)
			}
		case frameDatagram:
			if st := c.stream(f.stream, f.route, true); st != nil {
				st.onDatagram(f.seq, f.data, now)
			}
		case frameWindow:
			if st := c.streams[f.stream]; st != nil && f.off > st.peerMax {
				st.peerMax = f.off
			}
		case frameReset:
			if st := c.streams[f.stream]; st != nil {
				st.reset = true
				c.removeStream(st)
			}
		}
	}

	if eliciting {
		c.ackPending++
		if c.ackDue.IsZero() {
			c.ackDue = now.Add(maxAckDelay)
		}
	}
	c.notify()
}

// onAck processes an ack frame
func (c *Conn) onAck(f *frame, now time.Time) {
	largest := f.ranges[0].hi
	ackDelay := time.Duration(f.delay) * 8 * time.Microsecond
	newest := map[*path]*sentPacket{}

	for _, r := range f.ranges {
		if uint64(r.hi-r.lo) > uint64(len(c.sent)) {
			for pn, sp := range c.sent {
				if pn >= r.lo && pn <= r.hi {
					c.acked(sp, now, newest)
				}
			}
			continue
		}
		for pn := r.lo; ; pn++ {
			if sp := c.sent[pn]; sp != nil {
				c.acked(sp, now, newest)
			} else if lr, ok := c.spurious[pn]; ok {
				delete(c.spurious, pn)
				if _, alive := c.paths[lr.path.link.ID]; alive {
					lr.path.onSpuriousLoss(lr.pathSeq)
				}
			}
			if pn == r.hi {
				break
			}
		}
	}

	for p, sp := range newest {
		if _, alive := c.paths[p.link.ID]; !alive {
			continue
		}
		delay := time.Duration(0)
		if sp.pn == largest {
			delay = ackDelay
		}
		p.onRTT(now.Sub(sp.sentAt), delay, now)
		if !p.hasAck || sp.pathSeq > p.largestAck {
			p.largestAck, p.hasAck = sp.pathSeq, true
		}
		if p.inflight > 0 {
			p.ptoDeadline = now.Add(p.pto())
		} else {
			p.ptoDeadline = time.Time{}
		}
		c.detectLoss(p, now)
	}
}

// acked releases one acknowledged packet
func (c *Conn) acked(sp *sentPacket, now time.Time, newest map[*path]*sentPacket) {
	delete(c.sent, sp.pn)
	if sp.done {
		return
	}
	sp.done = true
	sp.path.onAcked(sp, now)
	if cur := newest[sp.path]; cur == nil || sp.pathSeq > cur.pathSeq {
		newest[sp.path] = sp
	}
}

// detectLoss declares packets lost by later acks on the same path or by age
func (c *Conn) detectLoss(p *path, now time.Time) {
	if !p.hasAck {
		p.trimSent()
		return
	}
	threshold := max(max(p.srtt, p.latest)*timeThreshold/8, p.srtt+4*p.rttvar) + maxAckDelay
	for _, sp := range p.sent {
		if sp.done {
			continue
		}
		if sp.pathSeq >= p.largestAck {
			break
		}
		if sp.pathSeq+p.reorderThresh <= p.largestAck || now.Sub(sp.sentAt) > threshold {
			c.lost(sp, now)
		}
	}
	p.trimSent()
}

// lost releases a lost packet and queues its frames again
func (c *Conn) lost(sp *sentPacket, now time.Time) {
	sp.done = true
	delete(c.sent, sp.pn)
	c.spurious[sp.pn] = lostRecord{path: sp.path, pathSeq: sp.pathSeq, at: now}
	sp.path.onLost(sp.size)
	c.requeue(sp)
}

// trimSent drops settled packets from the front of the outstanding list
func (p *path) trimSent() {
	i := 0
	for i < len(p.sent) && p.sent[i].done {
		i++
	}
	p.sent = p.sent[i:]
}

// onPTO probes a silent path, resends what is in flight once it stays silent, and drops it after too many timeouts
func (c *Conn) onPTO(p *path, now time.Time) {
	p.onPTO()
	if p.ptoCount >= ptoLossCount {
		for _, sp := range p.sent {
			if !sp.done {
				c.lost(sp, now)
			}
		}
		p.trimSent()
	}
	if p.ptoCount >= maxPTOCount {
		c.log.Debug("path timed out", "link", p.link.ID)
		delete(c.paths, p.link.ID)
		go c.s.RemoveLink(p.link)
		return
	}
	p.ptoDeadline = now.Add(p.pto())
	c.ctrlPing(p, now)
}

// reorderHold is how long datagrams wait for a gap to fill, covering the RTT spread across paths
func (c *Conn) reorderHold() time.Duration {
	var lo, hi, jitter time.Duration
	first := true
	for _, p := range c.paths {
		if first || p.srtt < lo {
			lo = p.srtt
		}
		if first || p.srtt > hi {
			hi = p.srtt
		}
		jitter = max(jitter, p.rttvar)
		first = false
	}
	return min(max((hi-lo)/2+4*jitter, 2*time.Millisecond), 150*time.Millisecond)
}

// flushReorder releases datagrams whose gaps waited too long, returning the next deadline
func (c *Conn) flushReorder(now time.Time) (time.Duration, bool) {
	hold := c.reorderHold()
	var next time.Duration
	ok := false
	for _, st := range c.streams {
		if !st.dgram {
			continue
		}
		if d, has := st.flushHeld(now, hold); has && (!ok || d < next) {
			next, ok = d, true
		}
	}
	return next, ok
}

// pruneGone forgets closed stream IDs and aged spurious-loss records
func (c *Conn) pruneGone(now time.Time) {
	for id, at := range c.gone {
		if now.Sub(at) > closedStreamTTL {
			delete(c.gone, id)
		}
	}
	for pn, lr := range c.spurious {
		if now.Sub(lr.at) > spuriousLossTTL {
			delete(c.spurious, pn)
		}
	}
}
