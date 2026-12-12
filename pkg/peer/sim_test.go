package peer

import (
	"testing"
	"time"
)

// TestSimPairDelivers checks delivery and delay
func TestSimPairDelivers(t *testing.T) {
	a, b := NewSimPair("t", LinkProfile{Delay: 5 * time.Millisecond}, LinkProfile{}, 1)
	defer a.Close()

	start := time.Now()
	if _, err := a.WritePacket([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := b.ReadPacket(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "hello" {
		t.Fatalf("got %q", buf[:n])
	}
	if elapsed := time.Since(start); elapsed < 5*time.Millisecond {
		t.Fatalf("delivered after %v, expected at least 5ms", elapsed)
	}
}

// TestSimPairLossAndRate checks that loss and rate caps drop packets
func TestSimPairLossAndRate(t *testing.T) {
	const count = 200
	a, b := NewSimPair("t", LinkProfile{Loss: 0.5, Bandwidth: 100_000}, LinkProfile{}, 2)
	defer a.Close()

	payload := make([]byte, 1000)
	for range count {
		a.WritePacket(payload)
	}

	got := 0
	buf := make([]byte, 1500)
	deadline := time.After(2 * time.Second)
	for got < count {
		done := make(chan struct{})
		go func() { b.ReadPacket(buf); close(done) }()
		select {
		case <-done:
			got++
		case <-deadline:
			goto out
		}
	}
out:
	if got == 0 || got >= count*3/4 {
		t.Fatalf("delivered %d of %d at 50%% loss", got, count)
	}
}

// TestSimPairClose checks that closing one end closes the other
func TestSimPairClose(t *testing.T) {
	a, b := NewSimPair("t", LinkProfile{}, LinkProfile{}, 3)
	a.Close()
	if _, err := b.ReadPacket(make([]byte, 1)); err != ErrClosed {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
}
