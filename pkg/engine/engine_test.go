package engine

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/connection/relay"
	_ "github.com/theairblow/turnable/pkg/init"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/turn"
	"github.com/theairblow/turnable/pkg/signal"
	"github.com/theairblow/turnable/pkg/transport"
)

// loopbackOutage lets a test cut the loopback platform off, like a dead call or a lost network
var loopbackOutage struct {
	mu    sync.Mutex
	down  bool
	peers []peer.Peer
	quota int // peers the next session may dial before being rejected, 0 for unlimited
}

// setLoopbackDown makes the loopback platform refuse new sessions and peers, and closes the peers it handed out
func setLoopbackDown(down bool) {
	loopbackOutage.mu.Lock()
	defer loopbackOutage.mu.Unlock()
	loopbackOutage.down = down
	if down {
		for _, p := range loopbackOutage.peers {
			_ = p.Close()
		}
		loopbackOutage.peers = nil
	}
}

// errLoopbackDown is returned while the loopback platform is cut off
var errLoopbackDown = errors.New("loopback platform is down")

// loopbackPlatform hands out plain UDP peers to the gateway, standing in for a TURN platform
type loopbackPlatform struct{}

// ID returns the platform ID
func (loopbackPlatform) ID() string { return "test.loopback" }

// SetLogger does nothing
func (loopbackPlatform) SetLogger(*slog.Logger) {}

// Open returns a session dialing the gateway directly
func (loopbackPlatform) Open(_ context.Context, req platform.OpenRequest) (platform.Session, error) {
	loopbackOutage.mu.Lock()
	defer loopbackOutage.mu.Unlock()
	if loopbackOutage.down {
		return nil, errLoopbackDown
	}
	s := loopbackSession{gateway: req.Gateway, cloak: req.Cloak, quota: int32(loopbackOutage.quota), dials: new(atomic.Int32)}
	loopbackOutage.quota = 0
	return s, nil
}

// loopbackSession dials plain UDP peers to the gateway
type loopbackSession struct {
	gateway, cloak string
	quota          int32         // peers the session may dial, 0 for unlimited
	dials          *atomic.Int32 // peers dialed so far
}

// Dial opens a cloaked UDP peer to the gateway
func (s loopbackSession) Dial(ctx context.Context) (peer.Peer, error) {
	if s.quota > 0 && s.dials.Add(1) > s.quota {
		return nil, fmt.Errorf("%w: allocation quota reached", turn.ErrRejected)
	}
	p, err := turn.DialDirect(s.gateway, peer.Limits{})
	if err != nil {
		return nil, err
	}
	p, err = platform.Cloak(ctx, s.cloak, cloak.Client, p)
	if err != nil {
		return nil, err
	}
	loopbackOutage.mu.Lock()
	defer loopbackOutage.mu.Unlock()
	if loopbackOutage.down {
		_ = p.Close()
		return nil, errLoopbackDown
	}
	loopbackOutage.peers = append(loopbackOutage.peers, p)
	return p, nil
}

// MaxPeers allows any number of peers
func (loopbackSession) MaxPeers() int { return 0 }

// Close does nothing
func (loopbackSession) Close() error { return nil }

// init registers the loopback platform
func init() {
	platform.Handlers.Register(&loopbackPlatform{})
}

// staticProvider serves a fixed user and set of routes
type staticProvider struct {
	mu     sync.RWMutex
	user   providers.User
	routes map[string]providers.Route
}

// ID returns the provider ID
func (p *staticProvider) ID() string { return "static" }

// Update does nothing
func (p *staticProvider) Update(json.RawMessage) error { return nil }

// ToJSON returns nothing
func (p *staticProvider) ToJSON() (json.RawMessage, error) { return nil, nil }

// AddRoute does nothing
func (p *staticProvider) AddRoute(*providers.Route) error { return nil }

// AddUser does nothing
func (p *staticProvider) AddUser(*providers.User) error { return nil }

// DeleteRoute does nothing
func (p *staticProvider) DeleteRoute(string) error { return nil }

// DeleteUser does nothing
func (p *staticProvider) DeleteUser(string) error { return nil }

// GetAllUsers returns the only user
func (p *staticProvider) GetAllUsers() []providers.User { return []providers.User{p.user} }

// Stop does nothing
func (p *staticProvider) Stop() error { return nil }

// GetRoute returns a route by ID
func (p *staticProvider) GetRoute(id string) (*providers.Route, error) {
	p.mu.RLock()
	r, ok := p.routes[id]
	p.mu.RUnlock()
	if !ok {
		return nil, errors.New("no such route")
	}
	return &r, nil
}

// GetUser returns the user when the UUID matches
func (p *staticProvider) GetUser(uuid string) (*providers.User, error) {
	if uuid != p.user.UUID {
		return nil, errors.New("no such user")
	}
	u := p.user
	return &u, nil
}

// GetAllRoutes returns every route
func (p *staticProvider) GetAllRoutes() []providers.Route {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []providers.Route
	for _, r := range p.routes {
		out = append(out, r)
	}
	return out
}

// freePort returns a port that was free a moment ago
func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// echoServers starts a TCP and a UDP echo server
func echoServers(t *testing.T) (tcpAddr, udpAddr string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = u.WriteTo(buf[:n], from)
		}
	}()
	return l.Addr().String(), u.LocalAddr().String()
}

// TestRelayEndToEnd tunnels TCP and UDP through a loopback relay server, once per cloak
func TestRelayEndToEnd(t *testing.T) {
	for _, cloakID := range []string{"none", "mask", "srtp"} {
		t.Run(cloakID, func(t *testing.T) { testRelayEndToEnd(t, cloakID) })
	}
}

// testRelayEndToEnd runs the end to end checks with every peer cloaked by cloakID
func testRelayEndToEnd(t *testing.T, cloakID string) {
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

	entry := config.PlatformEntry{Platform: "test.loopback", Public: true, Sections: config.Sections{"turn": json.RawMessage(`{"peers":3}`)}}
	platforms := config.NewPlatformMap()
	platforms.Set("lo", entry)

	gatewayPort := freePort(t, "udp")
	serverCfg := &config.ServerConfig{
		Provider:   "static",
		Public:     true,
		Platforms:  platforms,
		PubKey:     pub,
		PrivKey:    priv,
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(gatewayPort)),
		Gateway:    "127.0.0.1",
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
		EntryID:  "lo",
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
	case <-time.After(10 * time.Second):
		t.Fatal("client never connected")
	}

	t.Run("tcp", func(t *testing.T) {
		conn, err := net.Dial("tcp", tcpLocal)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		payload := make([]byte, 4<<20)
		_, _ = rand.Read(payload)
		go func() { _, _ = conn.Write(payload) }()

		got := make([]byte, len(payload))
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("tcp echo mismatch")
		}
	})

	t.Run("udp", func(t *testing.T) {
		conn, err := net.Dial("udp", udpLocal)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		buf := make([]byte, 2048)
		for i := range 50 {
			msg := []byte("datagram " + strconv.Itoa(i))
			if _, err := conn.Write(msg); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("datagram %d: %v", i, err)
			}
			if !bytes.Equal(buf[:n], msg) {
				t.Fatalf("got %q, want %q", buf[:n], msg)
			}
		}
	})

	t.Run("rejects unknown user", func(t *testing.T) {
		bad := *target
		bad.UserUUID = "00000000-0000-4000-8000-000000000000"
		c := NewTurnableClient(&bad)
		if err := c.Start([]string{"127.0.0.1:" + strconv.Itoa(freePort(t, "tcp")), "127.0.0.1:" + strconv.Itoa(freePort(t, "udp"))}); err != nil {
			t.Fatal(err)
		}
		defer c.Stop()
		select {
		case ev := <-c.Events():
			if ev.Connected || ev.Err == nil {
				t.Fatalf("expected a rejection, got %+v", ev)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no rejection")
		}
	})
}

// TestMTUMatchesTransport checks the MTU report against the transport limit
func TestMTUMatchesTransport(t *testing.T) {
	r, err := ComputeMTU(config.TypeRelay, nil, "", 1500)
	if err != nil {
		t.Fatal(err)
	}
	// a peer's payload limit minus what signaling and the transport wrap around each datagram
	runtime := turn.PeerMTU(1500, false, true) - signal.Overhead - transport.DatagramOverhead
	if r.Datagram != runtime {
		t.Fatalf("report says %d, transport allows %d", r.Datagram, runtime)
	}
}

// setPortHint changes the port hint of a route
func (p *staticProvider) setPortHint(id string, port int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.routes[id]
	r.PortHint = port
	p.routes[id] = r
}

// setRoute replaces a route of the static provider
func (p *staticProvider) setRoute(id string, route providers.Route) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.routes[id] = route
}

// TestConfigUpdate checks that a client with a stale config gets the server's, and again after the server changes it
func TestConfigUpdate(t *testing.T) {
	tcpEcho, _ := echoServers(t)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	userUUID := "6f1c2a8e-3b7d-4c9a-9e21-5d4f8b0a7c13"
	t.Cleanup(func(prev time.Duration) func() { return func() { relay.ConfigCheckEvery = prev } }(relay.ConfigCheckEvery))
	relay.ConfigCheckEvery = 250 * time.Millisecond
	provider := &staticProvider{
		user:   providers.User{UUID: userUUID},
		routes: map[string]providers.Route{"tcp": {ID: "tcp", Target: tcpEcho, Socket: "tcp", Public: true, PortHint: 4000}},
	}
	platforms := config.NewPlatformMap()
	platforms.Set("lo", config.PlatformEntry{Platform: "test.loopback", Public: true, Sections: config.Sections{"turn": json.RawMessage(`{"peers":1}`)}})

	serverCfg := config.ServerConfig{
		Provider:   "static",
		Public:     true,
		Platforms:  platforms,
		PubKey:     base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		PrivKey:    base64.StdEncoding.EncodeToString(dk.Bytes()),
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp"))),
		Gateway:    "127.0.0.1",
	}
	server := NewTurnableServer("srv", &serverCfg, provider)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	servers := config.ServersConfig{Servers: map[string]config.ServerConfig{"srv": serverCfg}}
	cfg, err := servers.GenerateClientConfig(map[string]providers.Provider{"static": provider}, userUUID, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Routes["tcp"] = config.ClientRoute{Socket: "tcp", PortHint: 1}

	// The hash has to survive the binary URL form clients are handed
	url, err := cfg.ToURL()
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err = config.ParseClientConfig([]byte(url)); err != nil {
		t.Fatal(err)
	}

	switcher, target, err := cfg.Switcher("", "", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	changes := make(chan config.ClientConfig, 4)
	switcher.OnChange(func(c config.ClientConfig) { changes <- c })

	client := NewSwitchingClient(target, switcher.Next)
	if err := client.Start([]string{"127.0.0.1:" + strconv.Itoa(freePort(t, "tcp"))}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Stop() })

	waitHint := func(want int) {
		t.Helper()
		select {
		case c := <-changes:
			if got := c.Routes["tcp"].PortHint; got != want {
				t.Fatalf("port hint is %d, want %d", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no update with port hint %d", want)
		}
	}
	waitHint(4000)

	provider.setPortHint("tcp", 5000)
	waitHint(5000)

	select {
	case <-changes:
		t.Fatal("update sent for an unchanged config")
	case <-time.After(4 * relay.ConfigCheckEvery):
	}
}

// TestLiveRouteChanges checks that socket and port hint changes a server pushes while connected
// move the client's route listeners without a reconnect
func TestLiveRouteChanges(t *testing.T) {
	tcpEcho, udpEcho := echoServers(t)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	userUUID := "6f1c2a8e-3b7d-4c9a-9e21-5d4f8b0a7c13"
	t.Cleanup(func(prev time.Duration) func() { return func() { relay.ConfigCheckEvery = prev } }(relay.ConfigCheckEvery))
	relay.ConfigCheckEvery = 250 * time.Millisecond

	hint := freePort(t, "tcp")
	provider := &staticProvider{
		user:   providers.User{UUID: userUUID},
		routes: map[string]providers.Route{"flip": {ID: "flip", Target: tcpEcho, Socket: "tcp", Public: true, PortHint: hint}},
	}
	platforms := config.NewPlatformMap()
	platforms.Set("lo", config.PlatformEntry{Platform: "test.loopback", Public: true, Sections: config.Sections{"turn": json.RawMessage(`{"peers":1}`)}})

	serverCfg := config.ServerConfig{
		Provider:   "static",
		Public:     true,
		Platforms:  platforms,
		PubKey:     base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		PrivKey:    base64.StdEncoding.EncodeToString(dk.Bytes()),
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp"))),
		Gateway:    "127.0.0.1",
	}
	server := NewTurnableServer("srv", &serverCfg, provider)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	servers := config.ServersConfig{Servers: map[string]config.ServerConfig{"srv": serverCfg}}
	cfg, err := servers.GenerateClientConfig(map[string]providers.Provider{"static": provider}, userUUID, nil)
	if err != nil {
		t.Fatal(err)
	}
	switcher, target, err := cfg.Switcher("", "", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	changes := make(chan config.ClientConfig, 8)
	switcher.OnChange(func(c config.ClientConfig) { changes <- c })

	client := NewSwitchingClient(target, switcher.Next)
	if err := client.Start(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Stop() })

	select {
	case ev := <-client.Events():
		if !ev.Connected {
			t.Fatalf("client failed to connect: %v", ev.Err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client never connected")
	}

	waitSockets := func(want TargetSocket) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; {
			if got := client.Sockets(); len(got) == 1 && got[0] == want {
				return
			} else if time.Now().After(deadline) {
				t.Fatalf("route listener is %+v, want %+v", got, want)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	waitRoute := func(want config.ClientRoute) {
		t.Helper()
		for {
			select {
			case c := <-changes:
				if c.Routes["flip"] == want {
					return
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("no update setting the route to %+v", want)
			}
		}
	}
	udpEchoRoundtrip := func(addr string) {
		t.Helper()
		conn, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		msg := []byte("live flip")
		_, _ = conn.Write(msg)
		buf := make([]byte, len(msg))
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("udp echo after the change: %v", err)
		}
		if !bytes.Equal(buf, msg) {
			t.Fatalf("udp echo mismatch: %q", buf)
		}
	}

	local := net.JoinHostPort("127.0.0.1", strconv.Itoa(hint))
	waitSockets(TargetSocket{RouteID: "flip", Socket: "tcp", Addr: local})

	conn, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("before the flip")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("tcp echo before the flip: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("tcp echo mismatch: %q", got)
	}
	_ = conn.Close()

	// The route turns into a UDP route, the listener follows without a reconnect
	provider.setRoute("flip", providers.Route{ID: "flip", Target: udpEcho, Socket: "udp", Public: true, PortHint: hint})
	waitRoute(config.ClientRoute{Socket: "udp", PortHint: hint})
	waitSockets(TargetSocket{RouteID: "flip", Socket: "udp", Addr: local})
	udpEchoRoundtrip(local)

	// A port hint change moves the listener
	moved := freePort(t, "udp")
	provider.setRoute("flip", providers.Route{ID: "flip", Target: udpEcho, Socket: "udp", Public: true, PortHint: moved})
	waitRoute(config.ClientRoute{Socket: "udp", PortHint: moved})
	waitSockets(TargetSocket{RouteID: "flip", Socket: "udp", Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(moved))})
	udpEchoRoundtrip(net.JoinHostPort("127.0.0.1", strconv.Itoa(moved)))
}

// TestSessionResume checks that a TCP connection survives every peer dying and the platform coming back later
func TestSessionResume(t *testing.T) {
	tcpEcho, _ := echoServers(t)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())

	t.Cleanup(func(prev time.Duration) func() { return func() { relay.NoPathsTimeout = prev } }(relay.NoPathsTimeout))
	relay.NoPathsTimeout = 500 * time.Millisecond
	t.Cleanup(func() { setLoopbackDown(false) })

	userUUID := "6f1c2a8e-3b7d-4c9a-9e21-5d4f8b0a7c13"
	provider := &staticProvider{
		user:   providers.User{UUID: userUUID},
		routes: map[string]providers.Route{"tcp": {ID: "tcp", Target: tcpEcho, Socket: "tcp", Public: true}},
	}
	entry := config.PlatformEntry{Platform: "test.loopback", Public: true, Sections: config.Sections{"turn": json.RawMessage(`{"peers":2}`)}}
	platforms := config.NewPlatformMap()
	platforms.Set("lo", entry)

	serverCfg := &config.ServerConfig{
		Provider:   "static",
		Public:     true,
		Platforms:  platforms,
		PubKey:     pub,
		PrivKey:    base64.StdEncoding.EncodeToString(dk.Bytes()),
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp"))),
		Gateway:    "127.0.0.1",
	}
	server := NewTurnableServer("srv", serverCfg, provider)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	retries := -1
	target := &config.ClientTarget{
		Type:            config.TypeRelay,
		ServerID:        "srv",
		EntryID:         "lo",
		Server:          config.ClientServer{Platforms: platforms, PubKey: pub, Gateway: serverCfg.GatewayAddr()},
		Entry:           entry,
		UserUUID:        userUUID,
		RetriesOverride: &retries,
		Routes:          []config.TargetRoute{{ID: "tcp", ClientRoute: config.ClientRoute{Socket: "tcp"}}},
	}
	local := net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "tcp")))
	client := NewTurnableClient(target)
	if err := client.Start([]string{local}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Stop() })

	events := client.Events()
	waitConnected := func() {
		t.Helper()
		timeout := time.After(30 * time.Second)
		for {
			select {
			case ev, ok := <-events:
				if !ok {
					t.Fatal("client gave up reconnecting")
				}
				if ev.Connected {
					return
				}
			case <-timeout:
				t.Fatal("client never connected")
			}
		}
	}
	waitConnected()

	conn, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo := func(msg string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("echo of %q: %v", msg, err)
		}
		if string(got) != msg {
			t.Fatalf("got %q, want %q", got, msg)
		}
	}
	echo("before the outage")

	setLoopbackDown(true)
	time.Sleep(2 * time.Second)
	setLoopbackDown(false)
	waitConnected()

	echo("after the outage")
}

// TestRejectedCredentials checks that a client renews rejected credentials and reaches its peer count
func TestRejectedCredentials(t *testing.T) {
	tcpEcho, _ := echoServers(t)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())

	userUUID := "6f1c2a8e-3b7d-4c9a-9e21-5d4f8b0a7c13"
	provider := &staticProvider{
		user:   providers.User{UUID: userUUID},
		routes: map[string]providers.Route{"tcp": {ID: "tcp", Target: tcpEcho, Socket: "tcp", Public: true}},
	}
	entry := config.PlatformEntry{Platform: "test.loopback", Public: true, Sections: config.Sections{"turn": json.RawMessage(`{"peers":3}`)}}
	platforms := config.NewPlatformMap()
	platforms.Set("lo", entry)

	serverCfg := &config.ServerConfig{
		Provider:   "static",
		Public:     true,
		Platforms:  platforms,
		PubKey:     pub,
		PrivKey:    base64.StdEncoding.EncodeToString(dk.Bytes()),
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp"))),
		Gateway:    "127.0.0.1",
	}
	server := NewTurnableServer("srv", serverCfg, provider)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	setLoopbackDown(true)
	setLoopbackDown(false)
	loopbackOutage.mu.Lock()
	loopbackOutage.quota = 1
	loopbackOutage.mu.Unlock()

	client := NewTurnableClient(&config.ClientTarget{
		Type:     config.TypeRelay,
		ServerID: "srv",
		EntryID:  "lo",
		Server:   config.ClientServer{Platforms: platforms, PubKey: pub, Gateway: serverCfg.GatewayAddr()},
		Entry:    entry,
		UserUUID: userUUID,
		Routes:   []config.TargetRoute{{ID: "tcp", ClientRoute: config.ClientRoute{Socket: "tcp"}}},
	})
	if err := client.Start([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "tcp")))}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Stop() })

	deadline := time.Now().Add(30 * time.Second)
	for {
		loopbackOutage.mu.Lock()
		peers := len(loopbackOutage.peers)
		loopbackOutage.mu.Unlock()
		if peers >= 3 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d peers, want 3", peers)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
