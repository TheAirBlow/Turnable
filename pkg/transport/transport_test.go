package transport

import (
	"bytes"
	"cmp"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"io"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/signal"
)

// pathProfile is one simulated path, used in both directions
type pathProfile struct {
	delay time.Duration
	loss  float64
	rate  float64
	queue int // packets queued before tail drop, 4096 when 0
}

// setup connects a client and server transport over the given paths
func setup(t *testing.T, paths []pathProfile) (client, server *Conn) {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	priv := base64.StdEncoding.EncodeToString(dk.Bytes())

	hub, err := signal.NewHub(priv, func(*signal.Session, *signal.Link, []byte) ([]byte, error) { return nil, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var sess *signal.Session
	for i, pp := range paths {
		prof := peer.LinkProfile{Delay: pp.delay, Jitter: pp.delay / 10, Loss: pp.loss, Bandwidth: pp.rate, QueueSize: cmp.Or(pp.queue, 4096)}
		c, s := peer.NewSimPair("path", prof, prof, uint64(i*7+1))
		go hub.Serve(s)
		if i == 0 {
			if sess, _, err = signal.Dial(ctx, c, pub, nil, nil); err != nil {
				t.Fatal(err)
			}
			client = New(sess, nil)
			continue
		}
		if _, err := sess.Join(ctx, c); err != nil {
			t.Fatal(err)
		}
	}

	select {
	case ss := <-hub.Accepted():
		server = New(ss, nil)
	case <-ctx.Done():
		t.Fatal("server never accepted")
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

// TestStreamMultipath checks throughput over three lossy paths
func TestStreamMultipath(t *testing.T) {
	const rate = 500_000
	client, server := setup(t, []pathProfile{
		{delay: 10 * time.Millisecond, loss: 0.02, rate: rate},
		{delay: 40 * time.Millisecond, loss: 0.02, rate: rate},
		{delay: 100 * time.Millisecond, loss: 0.02, rate: rate},
	})

	payload := make([]byte, 6<<20)
	_, _ = rand.Read(payload)

	st, err := client.OpenStream(3)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	go func() {
		_, _ = st.Write(payload)
		_ = st.Close()
	}()

	remote, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if remote.Route() != 3 || remote.Datagram() {
		t.Fatalf("unexpected stream route %d datagram %v", remote.Route(), remote.Datagram())
	}

	got, err := io.ReadAll(remote)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	throughput := float64(len(payload)) / elapsed.Seconds()
	t.Logf("%d bytes in %v, %.0f KB/s of %.0f KB/s total capacity", len(payload), elapsed, throughput/1000, 3*rate/1000.0)
	if throughput < 0.8*3*rate && !raceEnabled {
		t.Errorf("throughput %.0f B/s is below 80%% of the combined path capacity", throughput)
	}
}

// TestDatagramsInOrder checks datagrams arrive in order across two paths
func TestDatagramsInOrder(t *testing.T) {
	client, server := setup(t, []pathProfile{
		{delay: 5 * time.Millisecond, rate: 1_000_000},
		{delay: 30 * time.Millisecond, rate: 1_000_000},
	})

	st, _ := client.OpenDatagram(1)
	const count = 2000
	go func() {
		buf := make([]byte, 1000)
		for i := range count {
			buf[0], buf[1] = byte(i>>8), byte(i)
			_, _ = st.Write(buf)
			if i%50 == 0 {
				time.Sleep(40 * time.Millisecond) // 1.25 MB/s against 2 MB/s of capacity
			}
		}
	}()

	remote, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if !remote.Datagram() {
		t.Fatal("expected a datagram channel")
	}

	buf := make([]byte, 2000)
	last, received, reordered := -1, 0, 0
	for received < count {
		_ = remote.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := remote.Read(buf)
		if err != nil {
			break
		}
		if n != 1000 {
			t.Fatalf("datagram of %d bytes", n)
		}
		seq := int(buf[0])<<8 | int(buf[1])
		if seq <= last {
			reordered++
		}
		last = seq
		received++
	}
	t.Logf("received %d of %d datagrams, %d out of order", received, count, reordered)
	if reordered > 0 {
		t.Errorf("%d datagrams delivered out of order", reordered)
	}
	if received < count*9/10 {
		t.Errorf("only %d of %d datagrams arrived on lossless paths", received, count)
	}
}

// TestPathFailover checks a transfer survives losing a path
func TestPathFailover(t *testing.T) {
	client, server := setup(t, []pathProfile{
		{delay: 10 * time.Millisecond, rate: 500_000},
		{delay: 20 * time.Millisecond, rate: 500_000},
	})

	st, _ := client.OpenStream(0)
	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	go func() {
		_, _ = st.Write(payload)
		_ = st.Close()
	}()

	remote, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}

	time.AfterFunc(300*time.Millisecond, func() {
		links := client.s.Links()
		client.s.RemoveLink(links[0])
	})

	got, err := io.ReadAll(remote)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch after losing a path: got %d bytes", len(got))
	}
}

// TestFrameRoundTrip encodes and decodes every frame type
func TestFrameRoundTrip(t *testing.T) {
	frames := []frame{
		{typ: framePing},
		{typ: frameAck, ranges: []ackRange{{90, 100}, {50, 80}, {3, 3}}, delay: 77},
		{typ: frameStream, stream: 9, route: 2, off: 1 << 40, fin: true, data: []byte("hi")},
		{typ: frameDatagram, stream: 4, route: 1, seq: 42, data: []byte("dgram")},
		{typ: frameWindow, stream: 9, off: 12345},
		{typ: frameReset, stream: 9},
	}
	var buf []byte
	for i := range frames {
		buf = appendFrame(buf, &frames[i])
	}
	got, err := parseFrames(buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(frames) {
		t.Fatalf("got %d frames", len(got))
	}
	if r := got[1].ranges; len(r) != 3 || r[1] != (ackRange{50, 80}) || r[2] != (ackRange{3, 3}) {
		t.Fatalf("ack ranges %v", r)
	}
	if !got[2].fin || got[2].off != 1<<40 || string(got[2].data) != "hi" {
		t.Fatalf("stream frame %+v", got[2])
	}
}

// TestRangeSet checks range merging and duplicates
func TestRangeSet(t *testing.T) {
	var r rangeSet
	for _, pn := range []uint32{1, 2, 5, 4, 3, 10, 8} {
		r.add(pn)
	}
	want := []ackRange{{10, 10}, {8, 8}, {1, 5}}
	if len(r.ranges) != len(want) {
		t.Fatalf("ranges %v", r.ranges)
	}
	for i := range want {
		if r.ranges[i] != want[i] {
			t.Fatalf("ranges %v, want %v", r.ranges, want)
		}
	}
	if r.add(4) {
		t.Fatal("duplicate accepted")
	}
}

// TestAckRangeEndingAtZero checks an ack that reports packet 0 after a gap survives a round trip
func TestAckRangeEndingAtZero(t *testing.T) {
	var r rangeSet
	for _, pn := range []uint32{2, 0} {
		r.add(pn)
	}
	f := frame{typ: frameAck, ranges: r.ranges}

	got, err := parseFrames(appendFrame(nil, &f))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].ranges) != 2 || got[0].ranges[1] != (ackRange{0, 0}) {
		t.Fatalf("ack ranges %+v", got)
	}
}

// TestSendQueueBounded checks unsent data stays near the delay budget instead of filling the buffers
func TestSendQueueBounded(t *testing.T) {
	const rate = 200 * 1024
	var paths []pathProfile
	for range 4 {
		paths = append(paths, pathProfile{delay: 20 * time.Millisecond, rate: rate})
	}
	client, server := setup(t, paths)

	const streams = 4
	stop := make(chan struct{})
	defer close(stop)
	for range streams {
		st, err := client.OpenStream(1)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 32<<10)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := st.Write(buf); err != nil {
					return
				}
			}
		}()
		remote, err := server.Accept()
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = io.Copy(io.Discard, remote) }()
	}

	time.Sleep(4 * time.Second)
	client.mu.Lock()
	queued := 0
	for _, st := range client.streams {
		queued += len(st.unsent)
	}
	budget := client.queueBudget()
	for _, p := range client.paths {
		if p.bw > rate {
			t.Errorf("path %d bandwidth estimate %.0f B/s exceeds the %d B/s cap", p.link.ID, p.bw, rate)
		}
	}
	client.mu.Unlock()

	t.Logf("%d KiB queued, budget %d KiB", queued>>10, budget>>10)
	if limit := budget + streams*sendBufferMin; queued > limit {
		t.Errorf("%d bytes queued, above the %d byte budget", queued, limit)
	}
}

// TestPacerEnforcesRate checks that a path paces packets instead of bursting past its rate limit
func TestPacerEnforcesRate(t *testing.T) {
	const rate = 200 * 1024
	client, server := setup(t, []pathProfile{
		{delay: 15 * time.Millisecond, rate: rate, queue: 16},
		{delay: 15 * time.Millisecond, rate: rate, queue: 16},
		{delay: 15 * time.Millisecond, rate: rate, queue: 16},
		{delay: 15 * time.Millisecond, rate: rate, queue: 16},
	})

	payload := make([]byte, 2<<20)
	_, _ = rand.Read(payload)

	st, err := client.OpenStream(0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = st.Write(payload)
		_ = st.Close()
	}()

	remote, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(remote)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	client.mu.Lock()
	var lost int
	for _, p := range client.paths {
		lost += p.lostTotal
	}
	client.mu.Unlock()
	t.Logf("total path losses under tight queue: %d", lost)
	if lost > 50 && !raceEnabled {
		t.Errorf("pacer caused %d losses on lossless rate-limited paths", lost)
	}
}

// TestDatagramLateArrivalAndSmallPriority checks that late reordered datagrams are delivered and small datagrams survive bulk overflow
func TestDatagramLateArrivalAndSmallPriority(t *testing.T) {
	c := &Conn{
		paths:    map[int]*path{},
		sent:     map[uint32]*sentPacket{},
		spurious: map[uint32]lostRecord{},
		streams:  map[uint32]*Stream{},
		gone:     map[uint32]time.Time{},
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	st := c.newStream(1, 0, true)

	now := time.Now()
	// Deliver seq 1 and 2 ahead of seq 0, then force skipGap
	st.onDatagram(1, []byte("one"), now)
	st.onDatagram(2, []byte("two"), now.Add(time.Millisecond))
	st.skipGap()
	if len(st.ready) != 2 {
		t.Fatalf("expected 2 ready datagrams after skipGap, got %d", len(st.ready))
	}

	// Late arrival of seq 0 must still be delivered rather than dropped
	st.onDatagram(0, []byte("zero"), now.Add(60*time.Millisecond))
	if len(st.ready) != 3 || string(st.ready[2]) != "zero" {
		t.Fatalf("expected late datagram to be delivered, ready=%d", len(st.ready))
	}

	// Saturate queue with large datagrams; large tail-drops, small datagram still fits, and sendSeq stays contiguous
	large := make([]byte, 1200)
	for range 64 {
		if _, err := st.Write(large); err != nil {
			t.Fatal(err)
		}
	}
	beforeSmall := len(c.dgrams)
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if len(c.dgrams) != beforeSmall+1 {
		t.Fatalf("small datagram was dropped under bulk queue pressure: len %d -> %d", beforeSmall, len(c.dgrams))
	}
	if st.sendSeq != 0 {
		t.Fatalf("sendSeq incremented before transmit: got %d", st.sendSeq)
	}

	// Assigning seq on transmit produces contiguous sequence numbers with no gaps
	c.mu.Lock()
	var frames []frame
	frames, _ = c.takeDatagrams(frames, 100000)
	c.mu.Unlock()
	for i, f := range frames {
		if f.seq != uint32(i) {
			t.Fatalf("frame %d has seq %d, want %d", i, f.seq, i)
		}
	}
}

// TestProbeRTTDrainsWindow checks that minRTT window expiry triggers a brief drain before updating minRTT
func TestProbeRTTDrainsWindow(t *testing.T) {
	p := newPath(nil)
	t0 := time.Now()
	p.onRTT(40*time.Millisecond, 0, t0)
	if p.minRTT != 40*time.Millisecond {
		t.Fatalf("minRTT = %v, want 40ms", p.minRTT)
	}

	// Sustained inflated RTT past minRTTWindow starts ProbeRTT rather than immediately poisoning minRTT
	t1 := t0.Add(minRTTWindow + time.Second)
	p.onRTT(200*time.Millisecond, 0, t1)
	if p.probeRTTUntil.IsZero() {
		t.Fatal("expected ProbeRTT to start after minRTTWindow")
	}
	if p.cwnd() != minCwnd {
		t.Fatalf("cwnd during ProbeRTT = %d, want %d", p.cwnd(), minCwnd)
	}
	if p.minRTT != 40*time.Millisecond {
		t.Fatalf("minRTT changed before ProbeRTT finished: %v", p.minRTT)
	}

	// Lower sample during drain becomes the new minRTT once ProbeRTT ends
	p.onRTT(55*time.Millisecond, 0, t1.Add(100*time.Millisecond))
	p.onRTT(60*time.Millisecond, 0, t1.Add(probeRTTDuration+time.Millisecond))
	if !p.probeRTTUntil.IsZero() {
		t.Fatal("ProbeRTT did not end after probeRTTDuration")
	}
	if p.minRTT != 55*time.Millisecond {
		t.Fatalf("minRTT after ProbeRTT = %v, want 55ms", p.minRTT)
	}
}
