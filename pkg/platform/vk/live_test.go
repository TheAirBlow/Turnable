//go:build live

package vk

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/flags"
	"github.com/theairblow/turnable/pkg/platform/sfu"
)

func liveBackend(t *testing.T) *backend {
	if err := flags.Set("data_path", os.Getenv("TURNABLE_DATA")); err != nil {
		t.Fatal(err)
	}
	h := &Handler{}
	h.SetLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	h.ensureInit()
	return &backend{h: h}
}

func alive(r sfu.Room) bool {
	select {
	case <-r.Done():
		return false
	default:
		return true
	}
}

// TestLiveProbeCalls checks how many calls one account holds and whether it can join its own call twice
func TestLiveProbeCalls(t *testing.T) {
	b := liveBackend(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	a, err := b.Create(ctx)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer a.Close()
	t.Logf("A created call %s", a.Link())

	b2, err := b.Join(ctx, a.Link())
	if err != nil {
		t.Logf("same account joining its own call twice: ERR %v", err)
	} else {
		defer b2.Close()
		time.Sleep(5 * time.Second)
		t.Logf("same call twice: A alive=%v B alive=%v", alive(a), alive(b2))
	}

	rooms := []sfu.Room{a}
	for i := 2; i <= 6; i++ {
		r, err := b.Create(ctx)
		if err != nil {
			t.Logf("call #%d: ERR %v", i, err)
			break
		}
		defer r.Close()
		rooms = append(rooms, r)
		time.Sleep(4 * time.Second)
		status := ""
		for j, o := range rooms {
			status += fmt.Sprintf(" %d=%v", j+1, alive(o))
		}
		t.Logf("after %d calls, alive:%s", i, status)
	}
}

const liveLink = "hSVcPQ_hhtM6ZPT-hLrz1JdcSt0rERcdfSbRcI99M4U"

// TestLiveJoin joins the standing SFU call
func TestLiveJoin(t *testing.T) {
	b := liveBackend(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	r, err := b.Join(ctx, liveLink)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	defer r.Close()
	time.Sleep(5 * time.Second)
	t.Logf("joined, alive=%v", alive(r))
}
