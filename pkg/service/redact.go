package service

import (
	"encoding/json"
	"net/url"

	pb "github.com/theairblow/turnable/pkg/service/proto"
	"google.golang.org/protobuf/proto"
)

// readonlyView returns resp as a read-only client may see it, without secrets, resp itself is left alone
func readonlyView(resp *pb.Response) *pb.Response {
	switch p := resp.Payload.(type) {
	case *pb.Response_GetInstance:
		r := proto.Clone(p.GetInstance).(*pb.GetInstanceResponse)
		if r.GetInfo().GetType() == pb.InstanceType_INSTANCE_TYPE_SERVER {
			r.Config = withoutPrivKey(r.Config)
		} else {
			r.Config = ""
		}
		return &pb.Response{RequestId: resp.RequestId, Payload: &pb.Response_GetInstance{GetInstance: r}}
	case *pb.Response_ListGroups:
		r := proto.Clone(p.ListGroups).(*pb.ListGroupsResponse)
		for _, g := range r.Groups {
			hideSubscriptionURL(g)
		}
		return &pb.Response{RequestId: resp.RequestId, Payload: &pb.Response_ListGroups{ListGroups: r}}
	case *pb.Response_GroupEvent:
		r := proto.Clone(p.GroupEvent).(*pb.GroupEvent)
		hideSubscriptionURL(r.Group)
		return &pb.Response{RequestId: resp.RequestId, Payload: &pb.Response_GroupEvent{GroupEvent: r}}
	}

	return resp
}

// withoutPrivKey drops the private key from a server config, an unreadable config is dropped whole
func withoutPrivKey(raw string) string {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return ""
	}

	delete(cfg, "priv_key")
	out, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	return string(out)
}

// hideSubscriptionURL cuts a subscription URL down to its origin, the path and query usually hold the user's token
func hideSubscriptionURL(g *pb.GroupInfo) {
	sub := g.GetSubscription()
	if sub == nil {
		return
	}

	u, err := url.Parse(sub.Url)
	if err != nil || u.Host == "" {
		sub.Url = ""
		return
	}
	sub.Url = u.Scheme + "://" + u.Host + "/"
}
