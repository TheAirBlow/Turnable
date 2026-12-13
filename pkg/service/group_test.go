package service

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/flags"
	_ "github.com/theairblow/turnable/pkg/init"
	pb "github.com/theairblow/turnable/pkg/service/proto"
)

// testClientURL builds a valid turnable:// config that connects to gateway
func testClientURL(t *testing.T, key, gateway, name string) string {
	t.Helper()
	raw := `{"servers":{"main":{"platforms":{"p":{"platform":"vk","vk":{"type":"turn"},"turn":{"peers":1}}},"pub_key":"` + key +
		`","gateway":"` + gateway + `"}},"uuid":"550e8400-e29b-41d4-a716-446655440000","routes":{"r":{"socket":"tcp"}},"name":"` + name + `"}`
	cfg, err := config.ParseClientConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}

	url, err := cfg.ToURL()
	if err != nil {
		t.Fatal(err)
	}
	return url
}

// startTestService starts a persisting service and stops it with the test
func startTestService(t *testing.T) *Server {
	t.Helper()
	if err := flags.Set("data_path", t.TempDir()); err != nil {
		t.Fatal(err)
	}

	s, err := NewServer(&config.ServiceConfig{Persist: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

func (s *Server) instance(id string) *Instance {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.instances[id]
}

func TestSubscriptionGroup(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())

	oneA := testClientURL(t, key, "203.0.113.1:5000", "one")
	oneB := testClientURL(t, key, "203.0.113.9:5000", "one")
	two := testClientURL(t, key, "203.0.113.2:5000", "two")

	var served atomic.Value
	served.Store(oneA + "\n" + two + "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.UserAgent(), "(service)") {
			t.Errorf("user agent = %q", r.UserAgent())
		}
		w.Header().Set("Profile-Title", "Plan")
		w.Header().Set("Subscription-Userinfo", "upload=1; download=2; total=10")
		_, _ = w.Write([]byte(served.Load().(string)))
	}))
	defer srv.Close()

	s := startTestService(t)
	if len(s.listGroups()) != 0 {
		t.Fatal("a fresh service has groups")
	}

	// A client needs a group and a subscription URL is not a client config
	if _, err := s.addClient(&pb.AddClientRequest{Config: oneA}, nil, true); err == nil {
		t.Fatal("a client without a group was accepted")
	}
	created, err := s.createGroup(context.Background(), "", srv.URL, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	gid := created.ID
	if _, err := s.addClient(&pb.AddClientRequest{Config: srv.URL, GroupId: gid}, nil, true); err == nil {
		t.Fatal("a subscription URL was accepted as a client config")
	}

	id1, err := s.addClient(&pb.AddClientRequest{GroupId: gid, Name: "first"}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	groups := s.listGroups()
	if len(groups) != 1 || groups[0].Type != "subscription" || groups[0].Name != "Plan" || !slices.Equal(groups[0].InstanceIds, []string{id1}) {
		t.Fatalf("groups = %+v", groups)
	}
	info := groups[0].Subscription
	if !info.AutoRefresh || info.RefreshMinutes != 30 || info.Upload != 1 || info.Total != 10 || len(info.Options) != 2 || len(info.Options[0].Platforms) != 1 {
		t.Fatalf("subscription defaults: %+v", info)
	}
	if s.instance(id1).rawConfig() != oneA || s.instance(id1).group() != gid {
		t.Fatal("first member does not run connection 0 of the group")
	}

	// Another connection joins the same group without a config of its own
	id2, err := s.addClient(&pb.AddClientRequest{GroupId: gid, SubscriptionOption: 1, Name: "second"}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if s.instance(id2).rawConfig() != two {
		t.Fatal("second member does not run connection 1")
	}
	if _, err := s.addClient(&pb.AddClientRequest{GroupId: gid, Config: oneA}, nil, true); err == nil {
		t.Fatal("a config was accepted for a subscription group")
	}
	if _, err := s.addClient(&pb.AddClientRequest{GroupId: gid, SubscriptionOption: 7}, nil, true); err == nil {
		t.Fatal("an option out of range was accepted")
	}

	// A refresh without changes keeps every instance
	g, _ := s.getGroup(gid)
	first, second := s.instance(id1), s.instance(id2)
	if err := s.refreshGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if s.instance(id1) != first || s.instance(id2) != second {
		t.Fatal("an unchanged subscription rebuilt an instance")
	}

	// Only the member whose connection changed takes the new config
	served.Store(oneB + "\n" + two + "\n")
	if err := s.refreshGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if s.instance(id1).rawConfig() != oneB || s.instance(id2) != second {
		t.Fatal("the changed connection was not applied to its member alone")
	}
	if s.instance(id1).link != first.link || s.instance(id1).group() != gid {
		t.Fatal("group state lost on rebuild")
	}

	// Connections are matched by name when their position moves
	served.Store(two + "\n" + oneB + "\n")
	if err := s.refreshGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if s.instance(id1).rawConfig() != oneB || s.instance(id1).link.index() != 1 {
		t.Fatal("a moved connection was not followed by name")
	}

	// Refresh settings
	off, minutes := false, int32(5)
	if err := s.updateGroup(context.Background(), &pb.UpdateGroupRequest{GroupId: gid, SubscriptionAutoRefresh: &off, SubscriptionRefreshMinutes: &minutes}); err != nil {
		t.Fatal(err)
	}
	if info := s.groupProto(g).Subscription; info.AutoRefresh || info.NextRefresh != 0 || info.RefreshMinutes != 5 || g.src.due(time.Now().Add(time.Hour)) {
		t.Fatalf("disabled: %+v", info)
	}

	// A dead subscription keeps the connections and reports the failure
	srv.Close()
	if err := s.refreshGroup(context.Background(), g); err == nil || s.groupProto(g).Subscription.Error == "" || s.instance(id1).rawConfig() != oneB {
		t.Fatalf("failed refresh: %v", err)
	}

	// Groups and member links survive a restart
	_ = s.Stop()
	restarted, err := NewServer(&config.ServiceConfig{Persist: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restarted.Stop() }()
	groups = restarted.listGroups()
	if len(groups) != 1 || groups[0].Id != gid || len(groups[0].InstanceIds) != 2 || len(groups[0].Subscription.Options) != 2 {
		t.Fatalf("restored groups = %+v", groups)
	}
	if restarted.instance(id1).link == nil || restarted.instance(id1).link.index() != 1 {
		t.Fatal("member link was not restored")
	}

	// Deleting the group moves its instances to the default group, still running their last connection
	if err := restarted.deleteGroup(gid, false); err != nil {
		t.Fatal(err)
	}
	if left := restarted.instance(id1); left == nil || left.group() != defaultGroupID || left.link != nil || len(restarted.listGroups()) != 1 {
		t.Fatal("instances did not move to the default group")
	}
}

func TestPlainGroup(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	cfg := testClientURL(t, base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()), "203.0.113.1:5000", "")

	s := startTestService(t)
	g, err := s.createGroup(context.Background(), "mine", "", nil, nil)
	if err != nil || g.groupType() != "" || g.src != nil {
		t.Fatalf("plain group: %+v, %v", g, err)
	}
	off := false
	if err := s.updateGroup(context.Background(), &pb.UpdateGroupRequest{GroupId: g.ID, SubscriptionAutoRefresh: &off}); err == nil {
		t.Fatal("refresh settings were accepted on a plain group")
	}

	id, err := s.addClient(&pb.AddClientRequest{Config: cfg, GroupId: g.ID}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.groupProto(g).InstanceIds, []string{id}) {
		t.Fatal("instance did not join the group")
	}
	if _, err := s.addClient(&pb.AddClientRequest{GroupId: g.ID}, nil, true); err == nil {
		t.Fatal("an empty config was accepted")
	}

	none := ""
	if err := s.updateInstance(&pb.UpdateInstanceRequest{InstanceId: id, GroupId: &none}); err == nil {
		t.Fatal("an instance was taken out of its group")
	}
	other, err := s.createGroup(context.Background(), "other", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.updateInstance(&pb.UpdateInstanceRequest{InstanceId: id, GroupId: &other.ID}); err != nil {
		t.Fatal(err)
	}
	if len(s.groupProto(g).InstanceIds) != 0 || len(s.groupProto(other).InstanceIds) != 1 {
		t.Fatal("instance did not move groups")
	}
	if err := s.updateInstance(&pb.UpdateInstanceRequest{InstanceId: id, GroupId: &g.ID}); err != nil {
		t.Fatal(err)
	}

	if err := s.deleteGroup(g.ID, true); err != nil {
		t.Fatal(err)
	}
	if s.instance(id) != nil {
		t.Fatal("instance outlived its group deleted with instances")
	}
}

func TestUpdateStoppedInstance(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	oldCfg := testClientURL(t, key, "203.0.113.1:5000", "")
	newCfg := testClientURL(t, key, "203.0.113.2:5000", "")

	s := startTestService(t)
	g, err := s.createGroup(context.Background(), "mine", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.addClient(&pb.AddClientRequest{Config: oldCfg, GroupId: g.ID}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.stopInstance(id, true); err != nil {
		t.Fatal(err)
	}

	if err := s.updateInstance(&pb.UpdateInstanceRequest{InstanceId: id, Config: &newCfg, ListenAddrs: []string{"127.0.0.1:0"}}); err != nil {
		t.Fatal(err)
	}
	inst := s.instance(id)
	if inst.rawConfig() != newCfg || inst.GetStatus() != pb.InstanceStatus_INSTANCE_STATUS_STOPPED {
		t.Fatalf("stopped instance after update: config changed=%v, status %v", inst.rawConfig() == newCfg, inst.GetStatus())
	}
}
