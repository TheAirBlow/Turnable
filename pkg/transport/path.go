package transport

import (
	"time"

	"github.com/theairblow/turnable/pkg/signal"
)

// Congestion and recovery constants
const (
	initialRTT       = 300 * time.Millisecond
	minCwnd          = 4 * 1200
	initialCwnd      = 32 * 1200
	maxCwnd          = 16 << 20
	packetThreshold  = 3  // initial later packets acked on the same path before one counts as lost
	maxReorderThresh = 16 // upper bound on the per-path reordering threshold
	timeThreshold    = 9  // time threshold is 9/8 of the RTT
	maxPTOCount      = 7  // consecutive probe timeouts before a path is declared dead
	ptoLossCount     = 2  // consecutive probe timeouts before in-flight packets count as lost, a single one may be a delayed ack
	maxAckDelay      = 10 * time.Millisecond
	pingInterval     = time.Second
	minRTTWindow     = 15 * time.Second
	probeRTTDuration = 200 * time.Millisecond // brief cwnd drain to sample unloaded minRTT without bufferbloat poisoning
	bwWindowRounds   = 10                     // round trips the max bandwidth sample is kept for
	startupGain      = 2.0                    // pacing and window gain while searching for the path's capacity
	lossBackoff      = 0.15                   // per-round loss rate treated as congestion rather than random loss
	minRoundLoss     = 4                      // lost packets a round needs before its loss rate counts
	maxBurst         = 2                      // packets a path may send back to back after idle before pacing applies
)

// gainCycle is the pacing gain per round trip once the capacity is known: probe up, drain, cruise
var gainCycle = [...]float64{1.25, 0.85, 1, 1, 1, 1, 1, 1}

// path is the sender's view of one link, with BBR-style rate estimation
type path struct {
	link *signal.Link

	srtt, rttvar, latest, minRTT time.Duration
	minRTTAt                     time.Time
	nextMinRTT                   time.Duration // lowest sample since minRTTAt, becomes minRTT once the window expires
	probeRTTUntil                time.Time     // while in the future, cwnd drops to minCwnd to drain standing queues
	hasRTT                       bool

	inflight int

	delivered     int64     // bytes acknowledged so far
	deliveredTime time.Time // when delivered last grew
	bw            float64   // max recent delivery rate in bytes/sec
	bwAt          time.Time // when bw was sampled
	startup       bool      // still searching for the path's capacity
	fullBw        float64   // bandwidth at the last startup growth check
	fullBwRounds  int       // rounds without 25% growth during startup
	slowCwnd      int       // window during startup, grows with every acked byte
	appLimited    int64     // delivered count until which samples are app-limited, 0 when not

	roundStart    time.Time
	roundAcked    int
	roundLost     int
	roundIdle     bool // the round carried app-limited samples
	lostTotal     int  // packets declared lost over the path lifetime
	cycleIdx      int
	cycleAt       time.Time
	pacerNext     time.Time // earliest time the next packet may leave
	reorderThresh uint64    // per-path out-of-order threshold before declaring loss
	nextSeq       uint64    // per-path send order
	largestAck    uint64    // highest per-path sequence acknowledged
	hasAck        bool
	lastSend      time.Time
	ptoCount      int
	ptoDeadline   time.Time

	sent []*sentPacket // outstanding packets in send order
}

// sentPacket is an ack-eliciting packet awaiting acknowledgement
type sentPacket struct {
	pn            uint32
	path          *path
	pathSeq       uint64
	sentAt        time.Time
	size          int
	delivered     int64     // path's delivered count when sent, for rate samples
	deliveredTime time.Time // path's deliveredTime when sent
	appLimited    bool      // sent while the sender had nothing more to send
	frames        []frame   // frames to resend when lost
	done          bool      // acknowledged or declared lost
}

// newPath creates the sender state of a link
func newPath(l *signal.Link) *path {
	now := time.Now()
	return &path{
		link:          l,
		srtt:          initialRTT,
		rttvar:        initialRTT / 2,
		startup:       true,
		slowCwnd:      initialCwnd,
		reorderThresh: packetThreshold,
		deliveredTime: now,
		roundStart:    now,
		cycleAt:       now,
	}
}

// onRTT folds an RTT sample into the estimate
func (p *path) onRTT(sample, ackDelay time.Duration, now time.Time) {
	if sample <= 0 {
		return
	}
	if p.nextMinRTT == 0 || sample < p.nextMinRTT {
		p.nextMinRTT = sample
	}
	if !p.hasRTT || sample < p.minRTT {
		p.minRTT, p.minRTTAt, p.nextMinRTT = sample, now, 0
		p.probeRTTUntil = time.Time{}
	} else if !p.probeRTTUntil.IsZero() && !now.Before(p.probeRTTUntil) {
		p.endProbeRTT(now)
	} else if p.probeRTTUntil.IsZero() && now.Sub(p.minRTTAt) > minRTTWindow {
		p.probeRTTUntil = now.Add(probeRTTDuration)
		p.nextMinRTT = 0
	}
	if sample-ackDelay >= p.minRTT {
		sample -= ackDelay
	}
	p.latest = sample
	if !p.hasRTT {
		p.srtt, p.rttvar, p.hasRTT = sample, sample/2, true
		return
	}
	d := p.srtt - sample
	if d < 0 {
		d = -d
	}
	p.rttvar = (3*p.rttvar + d) / 4
	p.srtt = (7*p.srtt + sample) / 8
}

// endProbeRTT finishes a probe-RTT drain and adopts the lowest RTT seen during it
func (p *path) endProbeRTT(now time.Time) {
	p.probeRTTUntil = time.Time{}
	if p.nextMinRTT > 0 {
		p.minRTT = p.nextMinRTT
	}
	p.minRTTAt, p.nextMinRTT = now, 0
}

// pto is the probe timeout for this path
func (p *path) pto() time.Duration {
	v := max(4*p.rttvar, time.Millisecond)
	return (p.srtt + v + maxAckDelay) << p.ptoCount
}

// baseRTT is the propagation delay estimate used for the window
func (p *path) baseRTT() time.Duration {
	if p.hasRTT {
		return p.minRTT
	}
	return p.srtt
}

// cwnd is the number of bytes allowed in flight
func (p *path) cwnd() int {
	if !p.probeRTTUntil.IsZero() {
		return minCwnd
	}
	if p.startup || p.bw == 0 {
		w := p.slowCwnd
		if limit := p.link.Bandwidth(); limit > 0 && p.hasRTT {
			capW := max(int(2*limit*(p.baseRTT()+p.rttvar).Seconds()), minCwnd)
			w = min(w, capW)
		}
		return w
	}
	// Include one rttvar so high-jitter links do not starve, capped at 2x baseRTT to avoid chasing bufferbloat
	rtt := min(p.baseRTT()+p.rttvar, p.baseRTT()*2)
	w := int(2 * p.bw * rtt.Seconds())
	return min(max(w, minCwnd), maxCwnd)
}

// rate is the pacing rate in bytes/sec
func (p *path) rate() float64 {
	var r float64
	switch {
	case p.bw == 0:
		r = float64(p.slowCwnd) / p.srtt.Seconds()
	case p.startup:
		r = max(startupGain*p.bw, float64(p.slowCwnd)/p.srtt.Seconds())
	default:
		r = gainCycle[p.cycleIdx] * p.bw
	}
	if limit := p.link.Bandwidth(); limit > 0 && limit < r {
		r = limit
	}
	return max(r, 1200)
}

// canSend reports whether the congestion window allows size more bytes in flight
func (p *path) canSend(size int) bool {
	return p.inflight+size <= p.cwnd()
}

// eta estimates when a packet sent now would arrive, used to keep the paths' arrival times aligned
func (p *path) eta(now time.Time, size int) time.Duration {
	wait := time.Duration(0)
	if p.pacerNext.After(now) {
		wait = p.pacerNext.Sub(now)
	}
	return wait + time.Duration(float64(size)/p.rate()*float64(time.Second)) + p.srtt/2
}

// onSent accounts a packet sent on this path
func (p *path) onSent(now time.Time, size int, inflight bool) {
	p.lastSend = now
	if inflight {
		p.inflight += size
		if p.ptoDeadline.IsZero() {
			p.ptoDeadline = now.Add(p.pto())
		}
	}

	interval := time.Duration(float64(size) / p.rate() * float64(time.Second))
	floor := now.Add(-time.Duration(maxBurst-1) * interval)
	if p.pacerNext.Before(floor) {
		p.pacerNext = floor
	}
	p.pacerNext = p.pacerNext.Add(interval)
}

// onAcked takes a delivery rate sample from an acknowledged packet
func (p *path) onAcked(sp *sentPacket, now time.Time) {
	p.inflight -= sp.size
	p.ptoCount = 0
	p.delivered += int64(sp.size)
	p.deliveredTime = now
	p.roundAcked++
	if p.appLimited != 0 && p.delivered > p.appLimited {
		p.appLimited = 0
	}
	if sp.appLimited {
		p.roundIdle = true
	}
	if p.hasAck && sp.pathSeq < p.largestAck {
		if gap := p.largestAck - sp.pathSeq; gap >= p.reorderThresh {
			p.reorderThresh = min(gap+1, maxReorderThresh)
		}
	}
	if p.startup {
		p.slowCwnd = min(p.slowCwnd+sp.size, maxCwnd)
	}

	if elapsed := now.Sub(sp.deliveredTime); elapsed > 0 {
		sample := float64(p.delivered-sp.delivered) / elapsed.Seconds()
		if limit := p.link.Bandwidth(); limit > 0 {
			sample = min(sample, limit)
		}
		window := max(time.Duration(bwWindowRounds)*p.srtt, time.Second)
		if sample >= p.bw || (!sp.appLimited && now.Sub(p.bwAt) > window) {
			p.bw, p.bwAt = sample, now
		}
	}
	p.endRound(now)
}

// markAppLimited flags the samples of what is in flight as app-limited, since the sender ran out of data
func (p *path) markAppLimited() {
	p.appLimited = max(p.delivered+int64(p.inflight), 1)
}

// onLost counts a lost packet toward this round's loss rate
func (p *path) onLost(size int) {
	p.inflight -= size
	p.roundLost++
	p.lostTotal++
}

// onSpuriousLoss widens the reordering threshold when a packet declared lost arrives late
func (p *path) onSpuriousLoss(pathSeq uint64) {
	if p.roundLost > 0 {
		p.roundLost--
	}
	if p.hasAck && pathSeq < p.largestAck {
		gap := p.largestAck - pathSeq
		if gap+1 > p.reorderThresh {
			p.reorderThresh = min(gap+1, maxReorderThresh)
		}
	}
}

// endRound advances per-round state once a round trip has passed
func (p *path) endRound(now time.Time) {
	if now.Sub(p.roundStart) < p.srtt {
		return
	}
	total := p.roundAcked + p.roundLost
	if p.roundLost >= minRoundLoss && float64(p.roundLost)/float64(total) > lossBackoff {
		p.bw *= 0.8
		p.bwAt = now
		p.startup = false
	} else if p.hasRTT && !p.roundIdle && p.minRTT > 0 && p.srtt > p.minRTT*2+30*time.Millisecond {
		// Standing queue on a shared bottleneck: ease off so the queue drains instead of bloating
		p.bw *= 0.9
		p.bwAt = now
		p.startup = false
	}

	if p.startup && p.bw > 0 && !p.roundIdle {
		if p.bw >= 1.25*p.fullBw {
			p.fullBw, p.fullBwRounds = p.bw, 0
		} else if p.fullBwRounds++; p.fullBwRounds >= 3 {
			p.startup = false
		}
		if limit := p.link.Bandwidth(); limit > 0 && p.bw >= 0.95*limit {
			p.startup = false
		}
	}

	if !p.startup && now.Sub(p.cycleAt) >= p.baseRTT() {
		p.cycleIdx = (p.cycleIdx + 1) % len(gainCycle)
		p.cycleAt = now
	}
	p.roundStart, p.roundAcked, p.roundLost, p.roundIdle = now, 0, 0, false
}

// onPTO shrinks the estimates after the path went silent
func (p *path) onPTO() {
	p.ptoCount++
	if p.ptoCount >= ptoLossCount {
		p.bw /= 2
		p.slowCwnd = minCwnd
	}
}
