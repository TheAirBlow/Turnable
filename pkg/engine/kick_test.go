package engine

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
)

// revocableProvider is a staticProvider whose user can be removed or lose a route
type revocableProvider struct {
	*staticProvider
	rmu    sync.Mutex
	gone   bool   // the user no longer exists
	denied string // route the user may no longer use
}

// GetUser returns the user as it is now
func (p *revocableProvider) GetUser(uuid string) (*providers.User, error) {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	if p.gone {
		return nil, errors.New("no such user")
	}

	u, err := p.staticProvider.GetUser(uuid)
	if err == nil && p.denied != "" {
		u.Routes.Disallowed = []string{p.denied}
	}
	return u, err
}

// revoke removes the user, or just a route of theirs when route is set
func (p *revocableProvider) revoke(route string) {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	if route == "" {
		p.gone = true
		return
	}
	p.denied = route
}

// relayFixture is a relay server with a client that has not started yet
type relayFixture struct {
	server   *TurnableServer
	provider *revocableProvider
	client   *TurnableClient
	userUUID string
	tcpLocal string
	udpLocal string
}

// start starts the client and waits until it is connected
func (f *relayFixture) start(t *testing.T) {
	t.Helper()
	if err := f.client.Start([]string{f.tcpLocal, f.udpLocal}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.client.Stop() })

	select {
	case ev := <-f.client.Events():
		if !ev.Connected {
			t.Fatalf("client failed to connect: %v", ev.Err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client never connected")
	}
}

// revocationSetup starts a relay server and a connected client with a TCP and a UDP route
func revocationSetup(t *testing.T) (server *TurnableServer, provider *revocableProvider, userUUID, tcpLocal, udpLocal string) {
	t.Helper()
	f := newRelayFixture(t)
	f.start(t)
	return f.server, f.provider, f.userUUID, f.tcpLocal, f.udpLocal
}

// newRelayFixture starts a relay server and builds a client with a TCP and a UDP route
func newRelayFixture(t *testing.T) *relayFixture {
	t.Helper()
	var userUUID string
	var provider *revocableProvider
	var server *TurnableServer
	tcpEcho, udpEcho := echoServers(t)

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	priv := base64.StdEncoding.EncodeToString(dk.Bytes())

	userUUID = "6f1c2a8e-3b7d-4c9a-9e21-5d4f8b0a7c13"
	provider = &revocableProvider{staticProvider: &staticProvider{
		user: providers.User{UUID: userUUID},
		routes: map[string]providers.Route{
			"tcp": {ID: "tcp", Target: tcpEcho, Socket: "tcp", Public: true},
			"udp": {ID: "udp", Target: udpEcho, Socket: "udp", Public: true},
		},
	}}

	entry := config.PlatformEntry{Platform: "test.loopback", Public: true, Sections: config.Sections{"turn": json.RawMessage(`{"peers":2}`)}}
	platforms := config.NewPlatformMap()
	platforms.Set("lo", entry)

	serverCfg := &config.ServerConfig{
		Provider:   "static",
		Public:     true,
		Platforms:  platforms,
		PubKey:     pub,
		PrivKey:    priv,
		ListenAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp"))),
		Gateway:    "127.0.0.1",
	}
	server = NewTurnableServer("srv", serverCfg, provider)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })

	target := &config.ClientTarget{
		Type:     config.TypeRelay,
		ServerID: "srv",
		EntryID:  "lo",
		Server:   config.ClientServer{Platforms: platforms, PubKey: pub, Gateway: serverCfg.GatewayAddr()},
		Entry:    entry,
		UserUUID: userUUID,
		Routes: []config.TargetRoute{
			{ID: "tcp", ClientRoute: config.ClientRoute{Socket: "tcp"}},
			{ID: "udp", ClientRoute: config.ClientRoute{Socket: "udp"}},
		},
	}

	return &relayFixture{
		server:   server,
		provider: provider,
		client:   NewTurnableClient(target),
		userUUID: userUUID,
		tcpLocal: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "tcp"))),
		udpLocal: net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t, "udp"))),
	}
}

// echoes reports whether a message sent to a local TCP route comes back
func echoes(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		return false
	}

	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadFull(conn, buf)
	return err == nil && string(buf) == "ping"
}

// TestKickedUserCannotComeBack checks that a deleted user loses their open tunnels and cannot open new ones
func TestKickedUserCannotComeBack(t *testing.T) {
	server, provider, userUUID, tcpLocal, _ := revocationSetup(t)

	if !echoes(tcpLocal) {
		t.Fatal("tunnel does not work before the revocation")
	}

	open, err := net.Dial("tcp", tcpLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	if _, err := open.Write([]byte("hold")); err != nil {
		t.Fatal(err)
	}

	provider.revoke("")
	if n := server.KickUser(userUUID); n == 0 {
		t.Fatal("kick closed nothing")
	}

	_ = open.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	for {
		if _, err := open.Read(buf); err != nil {
			break
		}
	}

	if echoes(tcpLocal) {
		t.Fatal("a kicked user opened a new tunnel")
	}
}

// TestRevokedRouteOnly checks that losing one route closes its tunnels while the others keep working
func TestRevokedRouteOnly(t *testing.T) {
	server, provider, userUUID, tcpLocal, udpLocal := revocationSetup(t)

	provider.revoke("tcp")
	server.KickUserRoutes(userUUID, map[string]bool{"tcp": true})

	if echoes(tcpLocal) {
		t.Fatal("the revoked route still works")
	}

	conn, err := net.Dial("udp", udpLocal)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	buf := make([]byte, 64)
	for i := range 20 {
		if _, err := conn.Write([]byte("datagram")); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Read(buf); err == nil {
			return
		} else if i == 19 {
			t.Fatalf("the other route stopped working: %v", err)
		}
	}
}
