package service

import (
	"encoding/json"
	"sort"

	pb "github.com/theairblow/turnable/pkg/service/proto"

	"github.com/theairblow/turnable/pkg/config/providers"
)

// routeFromInfo converts a protobuf route into a provider route
func routeFromInfo(info *pb.RouteInfo) *providers.Route {
	r := &providers.Route{
		ID:        info.Id,
		Target:    info.Target,
		Socket:    info.Socket,
		Transport: info.Transport,
		PortHint:  int(info.PortHint),
		Name:      providers.Name{Singular: info.Name},
		Public:    info.Public,
	}

	if m := info.NameMultiple; m != nil {
		r.Name.Multiple = &providers.NameMultiple{
			Strategy:  m.Strategy,
			Delimiter: m.Delimiter,
			Priority:  int(m.Priority),
			Override:  m.Override,
		}
	}

	return r
}

// routeToInfo converts a provider route into its protobuf form
func routeToInfo(r providers.Route) *pb.RouteInfo {
	info := &pb.RouteInfo{
		Id:        r.ID,
		Target:    r.Target,
		Socket:    r.Socket,
		Transport: r.Transport,
		PortHint:  int32(r.PortHint),
		Name:      r.Name.Singular,
		Public:    r.Public,
	}

	if m := r.Name.Multiple; m != nil {
		info.NameMultiple = &pb.NameMultipleInfo{
			Strategy:  m.Strategy,
			Delimiter: m.Delimiter,
			Priority:  int32(m.Priority),
			Override:  m.Override,
		}
	}

	return info
}

// accessFromInfo converts protobuf access rules into provider access rules
func accessFromInfo(info *pb.AccessInfo) providers.Access {
	if info == nil {
		return providers.Access{}
	}

	a := providers.Access{Allowed: info.Allowed, Disallowed: info.Disallowed}
	if len(info.Overrides) > 0 {
		a.Overrides = make(map[string]json.RawMessage, len(info.Overrides))
		for id, patch := range info.Overrides {
			a.Overrides[id] = json.RawMessage(patch)
		}
	}

	return a
}

// accessToInfo converts provider access rules into their protobuf form
func accessToInfo(a providers.Access) *pb.AccessInfo {
	info := &pb.AccessInfo{Allowed: a.Allowed, Disallowed: a.Disallowed}
	if len(a.Overrides) > 0 {
		info.Overrides = make(map[string]string, len(a.Overrides))
		for id, patch := range a.Overrides {
			info.Overrides[id] = string(patch)
		}
	}

	return info
}

// userFromInfo converts a protobuf user into a provider user
func userFromInfo(info *pb.UserInfo) *providers.User {
	u := &providers.User{UUID: info.Uuid, Routes: accessFromInfo(info.Routes)}
	if len(info.Servers) > 0 {
		u.Servers = make(map[string]providers.Access, len(info.Servers))
		for _, s := range info.Servers {
			u.Servers[s.ServerId] = accessFromInfo(s.Access)
		}
	}

	return u
}

// userToInfo converts a provider user into its protobuf form
func userToInfo(u providers.User) *pb.UserInfo {
	info := &pb.UserInfo{Uuid: u.UUID, Routes: accessToInfo(u.Routes)}
	for id, a := range u.Servers {
		info.Servers = append(info.Servers, &pb.ServerAccessInfo{ServerId: id, Access: accessToInfo(a)})
	}
	sort.Slice(info.Servers, func(i, j int) bool { return info.Servers[i].ServerId < info.Servers[j].ServerId })

	return info
}
