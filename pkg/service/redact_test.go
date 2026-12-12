package service

import (
	"strings"
	"testing"

	pb "github.com/theairblow/turnable/pkg/service/proto"
)

func TestReadonlyViewHidesSecrets(t *testing.T) {
	server := &pb.Response{Payload: &pb.Response_GetInstance{GetInstance: &pb.GetInstanceResponse{
		Info:   &pb.InstanceInfo{Type: pb.InstanceType_INSTANCE_TYPE_SERVER},
		Config: `{"provider":"p","priv_key":"secret","pub_key":"pub"}`,
	}}}
	view := readonlyView(server).GetGetInstance().Config
	if strings.Contains(view, "secret") || !strings.Contains(view, "pub") {
		t.Errorf("server config = %s", view)
	}
	if !strings.Contains(server.GetGetInstance().Config, "secret") {
		t.Error("the shared response was modified")
	}

	client := &pb.Response{Payload: &pb.Response_GetInstance{GetInstance: &pb.GetInstanceResponse{
		Info:   &pb.InstanceInfo{Type: pb.InstanceType_INSTANCE_TYPE_CLIENT},
		Config: "turnable://abc",
	}}}
	if got := readonlyView(client).GetGetInstance().Config; got != "" {
		t.Errorf("client config = %q, want it hidden", got)
	}

	groups := &pb.Response{Payload: &pb.Response_ListGroups{ListGroups: &pb.ListGroupsResponse{Groups: []*pb.GroupInfo{
		{Subscription: &pb.SubscriptionInfo{Url: "https://panel.example/sub/token123?x=1"}},
	}}}}
	if got := readonlyView(groups).GetListGroups().Groups[0].Subscription.Url; got != "https://panel.example/" {
		t.Errorf("subscription url = %q", got)
	}
}

func TestLostRoutes(t *testing.T) {
	was := grant{routes: map[string]string{"a": "tcp|1.1.1.1:1", "b": "udp|1.1.1.1:2", "c": "tcp|1.1.1.1:3"}}
	now := grant{routes: map[string]string{"a": "tcp|1.1.1.1:1", "b": "udp|9.9.9.9:2"}}

	lost := lostRoutes(was, now)
	if len(lost) != 2 || !lost["b"] || !lost["c"] {
		t.Errorf("lost = %v, want b (moved) and c (gone)", lost)
	}

	if !lostPlatform(grant{platforms: map[string]bool{"s/p": true}}, grant{platforms: map[string]bool{}}) {
		t.Error("a lost platform was not noticed")
	}
}
