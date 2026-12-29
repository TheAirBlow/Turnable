package sfu_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/theairblow/turnable/pkg/cloak"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/sfu"
	"github.com/theairblow/turnable/pkg/platform/sfu/sfutest"
)

// direct relays the handshake straight into the server, standing in for the secure handshake
func direct(s *sfu.Server) platform.Relay {
	return func(ctx context.Context, p peer.Peer, request []byte) ([]byte, error) {
		go func() {
			sp := <-s.Accept()
			buf := make([]byte, 64)
			n, _ := sp.ReadPacket(buf)
			_, _ = sp.WritePacket(buf[:n])
		}()
		if _, err := p.WritePacket([]byte("ping")); err != nil {
			return nil, err
		}
		buf := make([]byte, 64)
		if _, err := p.ReadPacket(buf); err != nil {
			return nil, err
		}
		return s.HandleExternalSignaling(ctx, request)
	}
}

func read(t *testing.T, p peer.Peer) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 2000)
		n, _ := p.ReadPacket(buf)
		got <- string(buf[:n])
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for a packet")
		return ""
	}
}

func TestBufferAssignAndTunnel(t *testing.T) {
	backend := sfutest.New()
	srv, err := sfu.Serve(context.Background(), backend, sfu.ServerConfig{ClientsPerCall: 2, MaxCalls: 2, Members: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sess, err := sfu.Open(context.Background(), backend, srv.BufferLink(), platform.OpenRequest{Peers: 2, Relay: direct(srv)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if sess.MaxPeers() != 2 {
		t.Fatalf("MaxPeers = %d, want 2", sess.MaxPeers())
	}

	for i := range 2 {
		cp, err := sess.Dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		msg := fmt.Sprintf("hello %d", i)
		if _, err := cp.WritePacket([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		sp := <-srv.Accept()
		if got := read(t, sp); got != msg {
			t.Fatalf("server read %q, want %q", got, msg)
		}
		if _, err := sp.WritePacket([]byte("back " + msg)); err != nil {
			t.Fatal(err)
		}
		if got := read(t, cp); got != "back "+msg {
			t.Fatalf("client read %q", got)
		}
	}
}

func TestCallCapacity(t *testing.T) {
	backend := sfutest.New()
	srv, err := sfu.Serve(context.Background(), backend, sfu.ServerConfig{ClientsPerCall: 2, MaxCalls: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	links := map[string]int{}
	for range 5 {
		body, err := srv.HandleExternalSignaling(context.Background(), []byte(`{"calls":1}`))
		if err != nil {
			t.Fatal(err)
		}
		var resp struct{ Links []string }
		if err := json.Unmarshal(body, &resp); err != nil {
			t.Fatal(err)
		}
		links[resp.Links[0]]++
	}
	if len(links) != 3 {
		t.Fatalf("5 clients at 2 per call used %d calls (%v), want 3", len(links), links)
	}
	for link, n := range links {
		if n > 2 {
			t.Fatalf("call %s holds %d clients, cap is 2", link, n)
		}
	}
}

func TestFallsBackToExternalSignaling(t *testing.T) {
	backend := sfutest.New()
	_, err := sfu.Open(context.Background(), backend, "", platform.OpenRequest{Peers: 3}, nil)
	var ext *platform.ExternalSignalingError
	if !errors.As(err, &ext) {
		t.Fatalf("err = %v, want an external signaling request", err)
	}
	if string(ext.Request) != `{"calls":3}` {
		t.Fatalf("request = %s", ext.Request)
	}

	srv, err := sfu.Serve(context.Background(), backend, sfu.ServerConfig{MaxCalls: 3}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	answer, err := srv.HandleExternalSignaling(context.Background(), ext.Request)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sfu.Open(context.Background(), backend, "", platform.OpenRequest{Peers: 3, External: answer}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if sess.MaxPeers() != 3 {
		t.Fatalf("MaxPeers = %d, want 3", sess.MaxPeers())
	}
}

func TestMembersOwnDistinctTags(t *testing.T) {
	backend := sfutest.New()
	srv, err := sfu.Serve(context.Background(), backend, sfu.ServerConfig{ClientsPerCall: 16, Members: 3}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	body, _ := srv.HandleExternalSignaling(context.Background(), []byte(`{"calls":1}`))
	sess, err := sfu.Open(context.Background(), backend, "", platform.OpenRequest{External: body}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	for range 20 {
		cp, err := sess.Dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = cp.WritePacket([]byte("x"))
		sp := <-srv.Accept()
		_, _ = sp.WritePacket([]byte("y"))
		if got := read(t, cp); got != "y" {
			t.Fatalf("client read %q", got)
		}
		select {
		case dup := <-srv.Accept():
			t.Fatalf("a second member answered for the same client: %v", dup.RemoteAddr())
		case <-time.After(10 * time.Millisecond):
		}
		_ = cp.Close()
		_ = sp.Close()
	}
}

func init() { cloak.Handlers.Register(&cloak.NoneHandler{}) }
