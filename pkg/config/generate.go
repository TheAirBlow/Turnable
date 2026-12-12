package config

import (
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/theairblow/turnable/pkg/config/providers"
)

// AccessibleEntries returns the platform entry IDs the user may use on this server
func (s ServerConfig) AccessibleEntries(serverID string, user *providers.User) []string {
	access, listed := user.Servers[serverID]
	if !s.Public && !listed {
		return nil
	}

	var out []string
	for _, id := range s.Platforms.IDs() {
		entry, _ := s.Platforms.Get(id)
		if access.Allows(id, entry.Public) {
			out = append(out, id)
		}
	}

	return out
}

// AccessibleRoutes returns the provider's routes the user may use, ordered by ID
func AccessibleRoutes(provider providers.Provider, user *providers.User) []providers.Route {
	var out []providers.Route
	for _, route := range provider.GetAllRoutes() {
		if user.Routes.Allows(route.ID, route.Public) {
			out = append(out, route)
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GenerateClientConfig builds the client config of a user over every server they may use
func (s *ServersConfig) GenerateClientConfig(provs map[string]providers.Provider, userUUID string, routeIDs []string) (*ClientConfig, error) {
	cfg := &ClientConfig{
		Type:    TypeRelay,
		Servers: map[string]ClientServer{},
		UUID:    userUUID,
		Routes:  map[string]ClientRoute{},
	}

	routes := map[string]providers.Route{}

	for _, serverID := range sortedKeys(s.Servers) {
		srv := s.Servers[serverID]
		provider, ok := provs[srv.Provider]
		if !ok {
			return nil, fmt.Errorf("server %s: provider '%s' is not loaded", serverID, srv.Provider)
		}

		user, err := provider.GetUser(userUUID)
		if err != nil {
			continue
		}

		entries := srv.AccessibleEntries(serverID, user)
		if len(entries) == 0 {
			continue
		}

		accessible := AccessibleRoutes(provider, user)
		wanted, err := selectRoutes(accessible, routeIDs)
		if err != nil {
			return nil, fmt.Errorf("server %s: %w", serverID, err)
		}
		if len(wanted) == 0 {
			continue
		}

		clientServer, err := srv.clientServer(serverID, user, entries)
		if err != nil {
			return nil, err
		}

		for _, route := range wanted {
			patched, err := patchRoute(route, user)
			if err != nil {
				return nil, err
			}

			if prev, seen := routes[route.ID]; seen && !reflect.DeepEqual(prev, patched) {
				return nil, fmt.Errorf("route %s differs between providers", route.ID)
			}
			routes[route.ID] = patched
		}

		cfg.Servers[serverID] = clientServer
	}

	if len(cfg.Servers) == 0 {
		return nil, errors.New("user has no accessible server with the requested routes")
	}

	ordered := make([]providers.Route, 0, len(routes))
	for _, id := range sortedKeys(routes) {
		route := routes[id]
		cfg.Routes[id] = clientRoute(route)
		ordered = append(ordered, route)
	}

	cfg.Name = ResolveName(ordered)

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("failed to validate generated client config: %w", err)
	}

	return cfg, nil
}

// clientServer builds the client view of this server for a user, over the entries they may use
func (s ServerConfig) clientServer(serverID string, user *providers.User, entries []string) (ClientServer, error) {
	out := ClientServer{
		Platforms: NewPlatformMap(),
		PubKey:    s.PubKey,
		Gateway:   s.GatewayAddr(),
		Cloak:     s.Cloak,
		Fallback:  s.Fallback,
	}

	for _, entryID := range entries {
		base, _ := s.Platforms.Get(entryID)
		entry, err := base.WithOverride(user.Servers[serverID].Overrides[entryID])
		if err != nil {
			return out, fmt.Errorf("server %s: platform %s: %w", serverID, entryID, err)
		}

		entry.Public = false
		out.Platforms.Set(entryID, entry)
	}

	return out, nil
}

// patchRoute applies the user's overrides to a route
func patchRoute(route providers.Route, user *providers.User) (providers.Route, error) {
	patched, err := route.WithOverride(user.Routes.Overrides[route.ID])
	if err != nil {
		return patched, fmt.Errorf("route %s: %w", route.ID, err)
	}

	return patched, nil
}

// clientRoute returns the client side settings of a route
func clientRoute(route providers.Route) ClientRoute {
	return ClientRoute{Socket: route.Socket, PortHint: route.PortHint, Name: route.Name.Singular}
}

// selectRoutes picks the requested routes from the accessible ones, or all of them
func selectRoutes(accessible []providers.Route, ids []string) ([]providers.Route, error) {
	if len(ids) == 0 {
		return accessible, nil
	}

	byID := make(map[string]providers.Route, len(accessible))
	for _, r := range accessible {
		byID[r.ID] = r
	}

	out := make([]providers.Route, 0, len(ids))
	for _, id := range ids {
		route, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("route %s is not available to the user", id)
		}
		out = append(out, route)
	}

	return out, nil
}

// ResolveName builds the display name of a config holding the given routes
func ResolveName(routes []providers.Route) string {
	switch len(routes) {
	case 0:
		return ""
	case 1:
		return routes[0].Name.Singular
	}

	sorted := append([]providers.Route{}, routes...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return priority(sorted[i]) > priority(sorted[j])
	})

	lead := providers.NameMultiple{Strategy: providers.StrategyConcat, Delimiter: ", "}
	for _, r := range sorted {
		if r.Name.Multiple != nil {
			lead = *r.Name.Multiple
			break
		}
	}

	switch lead.Strategy {
	case providers.StrategyForce:
		return lead.Override
	case providers.StrategyFirst:
		return sorted[0].Name.Singular
	}

	delimiter := lead.Delimiter
	if delimiter == "" {
		delimiter = ", "
	}

	names := make([]string, 0, len(sorted))
	for _, r := range sorted {
		if r.Name.Singular != "" {
			names = append(names, r.Name.Singular)
		}
	}

	return strings.Join(names, delimiter)
}

// priority returns a route's name priority, routes without multi-route naming rank last
func priority(r providers.Route) int {
	if r.Name.Multiple == nil {
		return -1 << 31
	}

	return r.Name.Multiple.Priority
}

// GenerateKeyPair generates an ML-KEM-768 key pair as base64 strings
func GenerateKeyPair() (pub, priv string, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return "", "", err
	}

	return base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()), base64.StdEncoding.EncodeToString(dk.Bytes()), nil
}
