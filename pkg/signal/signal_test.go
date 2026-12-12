package signal

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
)

// testKeys generates a server key pair
func testKeys(t *testing.T) (pub, priv string) {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()), base64.StdEncoding.EncodeToString(dk.Bytes())
}

// lossy returns a delayed link losing a fifth of packets
func lossy() peer.LinkProfile {
	return peer.LinkProfile{Delay: 10 * time.Millisecond, Jitter: 5 * time.Millisecond, Loss: 0.2}
}

// TestHandshakeAuthJoin authorizes over a lossy link and joins a second peer
func TestHandshakeAuthJoin(t *testing.T) {
	pub, priv := testKeys(t)
	hub, err := NewHub(priv, func(s *Session, l *Link, body []byte) ([]byte, error) {
		if string(body) != "let me in" {
			return nil, errors.New("bad auth")
		}
		return []byte("welcome"), nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c1, s1 := peer.NewSimPair("p1", lossy(), lossy(), 10)
	go hub.Serve(s1)

	sess, resp, err := Dial(ctx, c1, pub, []byte("let me in"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp) != "welcome" {
		t.Fatalf("auth response %q", resp)
	}

	var server *Session
	select {
	case server = <-hub.Accepted():
	case <-ctx.Done():
		t.Fatal("server never accepted the session")
	}
	if server.ID != sess.ID {
		t.Fatal("session IDs differ")
	}

	got := make(chan string, 4)
	server.Handle(NSPlatform, func(l *Link, id byte, payload []byte) {
		got <- string(payload)
	})

	c2, s2 := peer.NewSimPair("p2", lossy(), lossy(), 20)
	go hub.Serve(s2)
	l2, err := sess.Join(ctx, c2)
	if err != nil {
		t.Fatal(err)
	}
	if len(server.Links()) != 2 {
		t.Fatalf("server has %d links, expected 2", len(server.Links()))
	}

	for range 20 {
		_ = l2.Send(NSPlatform, 7, []byte("over secondary"))
	}
	select {
	case msg := <-got:
		if msg != "over secondary" {
			t.Fatalf("got %q", msg)
		}
	case <-ctx.Done():
		t.Fatal("no packet over the secondary link")
	}
}

// TestHandshakeRejected checks that an auth rejection reaches the client
func TestHandshakeRejected(t *testing.T) {
	pub, priv := testKeys(t)
	hub, _ := NewHub(priv, func(*Session, *Link, []byte) ([]byte, error) {
		return nil, errors.New("go away")
	}, nil)
	defer hub.Close()

	c, s := peer.NewSimPair("p", peer.LinkProfile{}, peer.LinkProfile{}, 30)
	go hub.Serve(s)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := Dial(ctx, c, pub, nil, nil)
	var rej *RejectedError
	if !errors.As(err, &rej) || rej.Msg != "go away" {
		t.Fatalf("expected rejection, got %v", err)
	}
}

// TestReplayWindow checks duplicate and stale counters
func TestReplayWindow(t *testing.T) {
	var w replayWindow
	for _, c := range []uint64{5, 3, 9, 4} {
		if !w.check(c) {
			t.Fatalf("fresh counter %d rejected", c)
		}
	}
	if w.check(3) || w.check(9) {
		t.Fatal("duplicate accepted")
	}
	if !w.check(9 + replayWindowSize) {
		t.Fatal("far counter rejected")
	}
	if w.check(5) {
		t.Fatal("counter outside the window accepted")
	}
}

// TestLimitAnnounced checks the server link adopts the rate limit its client announces
func TestLimitAnnounced(t *testing.T) {
	pub, priv := testKeys(t)
	hub, _ := NewHub(priv, func(*Session, *Link, []byte) ([]byte, error) { return nil, nil }, nil)
	defer hub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	limited := peer.LinkProfile{Bandwidth: 200 * 1024}
	c1, s1 := peer.NewSimPair("p1", limited, peer.LinkProfile{}, 40)
	go hub.Serve(s1)
	sess, _, err := Dial(ctx, c1, pub, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := <-hub.Accepted()

	c2, s2 := peer.NewSimPair("p2", limited, peer.LinkProfile{}, 50)
	go hub.Serve(s2)
	if _, err := sess.Join(ctx, c2); err != nil {
		t.Fatal(err)
	}

	links := server.Links()
	if len(links) != 2 {
		t.Fatalf("server has %d links, expected 2", len(links))
	}
	for _, l := range links {
		if got := l.Bandwidth(); got != 200*1024 {
			t.Errorf("server link %d bandwidth %v, want %v", l.ID, got, 200*1024)
		}
	}
}
