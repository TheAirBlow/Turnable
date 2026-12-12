package engine

import (
	"errors"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/flags"
)

// TestQuitAfterAuth checks that the flag disconnects the client gracefully instead of exiting the process
func TestQuitAfterAuth(t *testing.T) {
	if err := flags.Set("quit_after_auth", "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = flags.Set("quit_after_auth", "false") })

	f := newRelayFixture(t)
	if err := f.client.Start([]string{f.tcpLocal, f.udpLocal}); err != nil {
		t.Fatal(err)
	}

	var last connection.ConnectEvent
	timeout := time.After(10 * time.Second)
	for open := true; open; {
		select {
		case ev, ok := <-f.client.Events():
			if !ok {
				open = false
				break
			}
			last = ev
		case <-timeout:
			t.Fatal("the client never disconnected")
		}
	}

	if !errors.Is(last.Err, connection.ErrQuitAfterAuth) {
		t.Fatalf("last event = %+v, want ErrQuitAfterAuth", last)
	}

	deadline := time.Now().Add(5 * time.Second)
	for f.client.IsRunning() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if f.client.IsRunning() {
		t.Fatal("the client still runs")
	}
}
