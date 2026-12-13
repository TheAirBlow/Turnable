package service

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	pb "github.com/theairblow/turnable/pkg/service/proto"
)

// testClient serves a test service on a Unix socket and connects to it
func testClient(t *testing.T) (*Server, *Client) {
	t.Helper()
	s := startTestService(t)
	sock := filepath.Join(t.TempDir(), "s.sock")
	if err := s.listenUnix(sock); err != nil {
		t.Fatal(err)
	}

	c, err := NewClient("unix", sock, ClientOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return s, c
}

// nextEvent returns the next pushed event of the given kind
func nextEvent(t *testing.T, c *Client, kind EventKind) Event {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev := <-c.WatchEvents():
			if ev.Kind == kind {
				return ev
			}
		case <-timeout:
			t.Fatalf("no event of kind %d", kind)
		}
	}
}

func testKey(t *testing.T) string {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
}

func TestAddThenStartClient(t *testing.T) {
	cfg := testClientURL(t, testKey(t), "203.0.113.1:5000", "cfg")
	s, c := testClient(t)

	g, err := c.CreateGroup(&pb.CreateGroupRequest{Name: "mine"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.AddClient(&pb.AddClientRequest{Config: cfg, GroupId: g.Id, Name: "quiet"})
	if err != nil {
		t.Fatal(err)
	}

	info := nextEvent(t, c, EventInstanceCreated).InstanceEvent.Info
	if info.Status != pb.InstanceStatus_INSTANCE_STATUS_STOPPED || info.Client.GetConfigName() != "cfg" ||
		len(info.Client.GetPlatforms()) != 1 || len(info.Client.GetRoutes()) != 1 {
		t.Fatalf("added client: %+v", info)
	}
	if s.instance(id).client.IsRunning() {
		t.Fatal("adding a client connected it")
	}
	list, err := c.ListInstances()
	if err != nil || len(list) != 1 || list[0].Client.GetPlatforms()[0].Id != "p" {
		t.Fatalf("list: %+v, %v", list, err)
	}

	if err := c.StartClient(id); err != nil {
		t.Fatal(err)
	}
	if status := s.instance(id).GetStatus(); status == pb.InstanceStatus_INSTANCE_STATUS_STOPPED {
		t.Fatal("client did not start")
	}
	if err := c.StartClient("missing"); err == nil {
		t.Fatal("an unknown client was started")
	}

	stats, err := c.GetStats(id, false)
	if err != nil || stats.Totals.Usage.Up != 0 {
		t.Fatalf("client stats: %+v, %v", stats, err)
	}
	if err := c.StopInstance(id); err != nil {
		t.Fatal(err)
	}
	if ev := nextEvent(t, c, EventInstanceStopped).InstanceEvent; !ev.Removed {
		t.Fatal("removal was not reported")
	}
}

func TestRetargetRunningClient(t *testing.T) {
	key := testKey(t)
	oldCfg := testClientURL(t, key, "203.0.113.1:5000", "")
	newCfg := testClientURL(t, key, "203.0.113.2:5000", "")
	s := startTestService(t)

	g := s.ensureDefaultGroup()
	id, err := s.addClient(&pb.AddClientRequest{Config: oldCfg, GroupId: g.ID, ListenAddrs: []string{"127.0.0.1:0"}}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	inst := s.instance(id)
	<-inst.settled

	s.opMu.Lock()
	defer s.opMu.Unlock()
	sp := inst.spec()
	sp.config, sp.listenAddrs, sp.platformID = newCfg, []string{"127.0.0.1:0"}, "main/p"
	applied, err := s.retargetLocked(inst, sp)
	if err != nil || !applied {
		t.Fatalf("retarget: applied=%v, %v", applied, err)
	}
	if s.instance(id) != inst || inst.rawConfig() != newCfg || inst.spec().platformID != "main/p" || inst.client.Target().Server.Gateway != "203.0.113.2:5000" {
		t.Fatal("settings were not applied to the running client")
	}

	// Listen addresses move without rebuilding the client
	sp = inst.spec()
	sp.listenAddrs = []string{"127.0.0.1:47213"}
	if applied, err := s.retargetLocked(inst, sp); err != nil || !applied {
		t.Fatalf("rebind: applied=%v, %v", applied, err)
	}
	if sockets := inst.client.Sockets(); len(sockets) != 1 || sockets[0].Addr != "127.0.0.1:47213" {
		t.Fatalf("sockets: %+v", sockets)
	}

	// Another set of routes needs a restart
	cfg, err := config.ParseClientConfig([]byte(newCfg))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Routes["other"] = config.ClientRoute{Socket: "udp"}
	sp = inst.spec()
	if sp.config, err = cfg.ToURL(); err != nil {
		t.Fatal(err)
	}
	if applied, err := s.retargetLocked(inst, sp); err != nil || applied {
		t.Fatalf("changed routes: applied=%v, %v", applied, err)
	}
}

func TestSlowRequestsRunAlongside(t *testing.T) {
	_, c := testClient(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	progress := make(chan *pb.ProbeProgress, 16)
	done := make(chan error, 1)
	go func() {
		// The address is reserved for documentation, so the connection only ends by timing out
		_, err := c.Probe(ctx, &pb.ProbeRequest{Services: "slow tcp:203.0.113.1:9", TimeoutSeconds: 30, Force: true},
			func(p *pb.ProbeProgress) { progress <- p })
		done <- err
	}()

	select {
	case p := <-progress:
		if p.Total != 1 {
			t.Fatalf("progress: %+v", p)
		}
	case err := <-done:
		t.Skipf("the network refused the connection at once: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no progress was reported")
	}

	if _, err := c.ListInstances(); err != nil {
		t.Fatalf("a read waited for the probe: %v", err)
	}
	if _, err := c.CreateGroup(&pb.CreateGroupRequest{Name: "mine"}); err != nil {
		t.Fatalf("a change waited for the probe: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "canceled") {
			t.Skipf("probe ended on its own: %v", err)
		}
		if err == nil {
			t.Fatal("canceled probe reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the probe was not canceled")
	}
}

func TestClientNameFallback(t *testing.T) {
	key := testKey(t)
	namedCfg := testClientURL(t, key, "203.0.113.1:5000", "From Config")
	unnamedCfg := testClientURL(t, key, "203.0.113.1:5000", "")
	s := startTestService(t)
	g := s.ensureDefaultGroup()

	id, err := s.addClient(&pb.AddClientRequest{Config: namedCfg, GroupId: g.ID}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.instance(id).Info().Name; got != "From Config" {
		t.Fatalf("empty request name with named config: got %q, want %q", got, "From Config")
	}

	id, err = s.addClient(&pb.AddClientRequest{Config: namedCfg, GroupId: g.ID, Name: "Explicit"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.instance(id).Info().Name; got != "Explicit" {
		t.Fatalf("explicit request name: got %q, want %q", got, "Explicit")
	}

	id, err = s.addClient(&pb.AddClientRequest{Config: unnamedCfg, GroupId: g.ID}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.instance(id).Info().Name; got != "Unnamed" {
		t.Fatalf("empty request and config name: got %q, want %q", got, "Unnamed")
	}

	if err := s.loadStopped(persistRecord{ID: "restored-named", Type: "client", Config: namedCfg, GroupID: g.ID}); err != nil {
		t.Fatal(err)
	}
	if got := s.instance("restored-named").Info().Name; got != "From Config" {
		t.Fatalf("restored stopped client with empty name: got %q, want %q", got, "From Config")
	}
}
