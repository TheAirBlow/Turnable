package engine

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/sfu"
	"github.com/theairblow/turnable/pkg/platform/sfu/sfutest"
)

// sfuCalls is the in-memory call platform every test.sfu handler talks to
var sfuCalls struct {
	mu      sync.Mutex
	backend *sfutest.Backend
	buffer  string
	hidden  bool // clients are not told where the buffer call is
}

// sfuPlatform is a call platform on top of the in-memory backend
type sfuPlatform struct{ log *slog.Logger }

// ID returns the platform ID
func (*sfuPlatform) ID() string { return "test.sfu" }

// SetLogger changes the logger
func (p *sfuPlatform) SetLogger(log *slog.Logger) { p.log = log }

// Open joins the calls the server prepares
func (p *sfuPlatform) Open(ctx context.Context, req platform.OpenRequest) (platform.Session, error) {
	sfuCalls.mu.Lock()
	backend, buffer := sfuCalls.backend, sfuCalls.buffer
	if sfuCalls.hidden {
		buffer = ""
	}
	sfuCalls.mu.Unlock()
	return sfu.Open(ctx, backend, buffer, req, p.log)
}

// Serve hosts the buffer call
func (p *sfuPlatform) Serve(ctx context.Context) (platform.Listener, error) {
	sfuCalls.mu.Lock()
	defer sfuCalls.mu.Unlock()
	s, err := sfu.Serve(ctx, sfuCalls.backend, sfu.ServerConfig{ClientsPerCall: 4, MaxCalls: 2, Members: 2}, p.log)
	if err != nil {
		return nil, err
	}
	sfuCalls.buffer = s.BufferLink()
	return s, nil
}

// init registers the SFU test platform
func init() {
	platform.Handlers.Register(&sfuPlatform{})
}

// TestSFUEndToEnd tunnels TCP and UDP through calls prepared over the buffer call
func TestSFUEndToEnd(t *testing.T) {
	for _, cloakID := range []string{"none", "srtp"} {
		t.Run(cloakID, func(t *testing.T) { testSFUEndToEnd(t, cloakID) })
	}
}

// testSFUEndToEnd runs the end to end checks with every peer cloaked by cloakID
func testSFUEndToEnd(t *testing.T, cloakID string) {
	runSFU(t, cloakID, false)
}

// TestSFUExternalSignaling reaches the calls through another platform when the buffer call is out of reach
func TestSFUExternalSignaling(t *testing.T) {
	runSFU(t, "none", true)
}

// runSFU tunnels through the SFU platform, relaying its handshake through a loopback platform when external is set
func runSFU(t *testing.T, cloakID string, external bool) {
	sfuCalls.mu.Lock()
	sfuCalls.backend = sfutest.New()
	sfuCalls.hidden = external
	sfuCalls.mu.Unlock()

	tcpEcho, udpEcho := echoServers(t)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	priv := base64.StdEncoding.EncodeToString(dk.Bytes())

	userUUID := "6f1c2a8e-3b7d-4c9a-9e21-5d4f8b0a7c13"
	provider := &staticProvider{
		user: providers.User{UUID: userUUID},
		routes: map[string]providers.Route{
			"tcp": {ID: "tcp", Target: tcpEcho, Socket: "tcp", Public: true},
			"udp": {ID: "udp", Target: udpEcho, Socket: "udp", Public: true},
		},
	}

	entry := config.PlatformEntry{Platform: "test.sfu", Public: true, Sections: config.Sections{"turn": json.RawMessage(`{"peers":2}`)}}
	platforms := config.NewPlatformMap()
	platforms.Set("sfu", entry)
	gateway := ""
	if external {
		platforms.Set("lo", config.PlatformEntry{Platform: "test.loopback", Public: true, SignalingOnly: true})
		gateway = "127.0.0.1"
	}

	serverCfg := &config.ServerConfig{
		Provider:   "static",
		Public:     true,
		Platforms:  platforms,
		PubKey:     pub,
		PrivKey:    priv,
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp"))),
		Gateway:    gateway,
		Cloak:      cloakID,
	}
	server := NewTurnableServer("srv", serverCfg, provider)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	target := &config.ClientTarget{
		Type:     config.TypeRelay,
		ServerID: "srv",
		EntryID:  "sfu",
		Server:   config.ClientServer{Platforms: platforms, PubKey: pub, Gateway: serverCfg.GatewayAddr(), Cloak: cloakID},
		Entry:    entry,
		UserUUID: userUUID,
		Routes: []config.TargetRoute{
			{ID: "tcp", ClientRoute: config.ClientRoute{Socket: "tcp"}},
			{ID: "udp", ClientRoute: config.ClientRoute{Socket: "udp"}},
		},
	}
	tcpLocal := net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "tcp")))
	udpLocal := net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp")))

	client := NewTurnableClient(target)
	if err := client.Start([]string{tcpLocal, udpLocal}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Stop() })

	select {
	case ev := <-client.Events():
		if !ev.Connected {
			t.Fatalf("client failed to connect: %v", ev.Err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("client never connected")
	}

	conn, err := net.Dial("tcp", tcpLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	go func() { _, _ = conn.Write(payload) }()
	got := make([]byte, len(payload))
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("tcp echo mismatch")
	}

	udp, err := net.Dial("udp", udpLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	buf := make([]byte, 2048)
	for i := range 20 {
		msg := []byte("datagram " + strconv.Itoa(i))
		if _, err := udp.Write(msg); err != nil {
			t.Fatal(err)
		}
		_ = udp.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := udp.Read(buf)
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], msg) {
			t.Fatalf("got %q, want %q", buf[:n], msg)
		}
	}
}
