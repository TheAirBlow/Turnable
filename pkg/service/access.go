package service

import (
	"fmt"
	"maps"
	"slices"

	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
)

// providerServer is a server instance running on a provider
type providerServer struct {
	id  string               // Server ID in user access rules
	cfg *config.ServerConfig // Parsed server config
}

// providerServers lists the server configs of the instances using a provider
func (s *Server) providerServers(providerUUID string) []providerServer {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []providerServer
	for _, inst := range s.instances {
		if inst.server == nil || inst.ProviderUUID != providerUUID {
			continue
		}

		cfg, err := config.ParseServerConfig([]byte(inst.rawConfig()))
		if err != nil {
			continue
		}
		out = append(out, providerServer{id: inst.serverID, cfg: cfg})
	}

	return out
}

// routeIDs returns the IDs of a provider's routes
func routeIDs(p providers.Provider) map[string]bool {
	ids := map[string]bool{}
	for _, r := range p.GetAllRoutes() {
		ids[r.ID] = true
	}
	return ids
}

// validateProviderUsers checks every user of a provider against the servers running on it
func (s *Server) validateProviderUsers(providerUUID string, p providers.Provider) error {
	for _, srv := range s.providerServers(providerUUID) {
		if err := srv.cfg.ValidateUsers(srv.id, p); err != nil {
			return fmt.Errorf("server %s: %w", srv.id, err)
		}
	}
	return nil
}

// validateProviderUser checks a user about to be added against the provider's routes and the servers running on it
func (s *Server) validateProviderUser(mp *ManagedProvider, user providers.User) error {
	routes := routeIDs(mp.Provider)
	for _, srv := range s.providerServers(mp.UUID) {
		if err := srv.cfg.ValidateUser(srv.id, user, routes); err != nil {
			return fmt.Errorf("server %s: %w", srv.id, err)
		}
	}
	return nil
}

// grant is what one user may reach through a provider
type grant struct {
	routes    map[string]string // Route ID to the target and socket it leads to
	platforms map[string]bool   // Platform entries as server/ID
}

// grants lists everything each user may reach
func (s *Server) grants(mp *ManagedProvider) map[string]grant {
	servers := s.providerServers(mp.UUID)
	routes := mp.Provider.GetAllRoutes()

	out := map[string]grant{}
	for _, user := range mp.Provider.GetAllUsers() {
		g := grant{routes: map[string]string{}, platforms: map[string]bool{}}
		for _, r := range routes {
			if user.Routes.Allows(r.ID, r.Public) {
				g.routes[r.ID] = r.Socket + "|" + r.Target
			}
		}

		for _, srv := range servers {
			access := user.Servers[srv.id]
			for _, id := range srv.cfg.Platforms.IDs() {
				if entry, _ := srv.cfg.Platforms.Get(id); access.Allows(id, entry.Public) {
					g.platforms[srv.id+"/"+id] = true
				}
			}
		}
		out[user.UUID] = g
	}

	return out
}

// kickLostAccess closes the tunnels of every user who lost access since before was taken.
// A user who is gone or lost a platform is kicked entirely, one who lost or changed a route only loses the tunnels on it.
func (s *Server) kickLostAccess(mp *ManagedProvider, before map[string]grant) {
	after := s.grants(mp)
	for user, was := range before {
		now, exists := after[user]
		if !exists || lostPlatform(was, now) {
			s.kickProviderUser(mp.UUID, user)
			continue
		}

		if lost := lostRoutes(was, now); len(lost) > 0 {
			s.kickProviderUserRoutes(mp.UUID, user, lost)
		}
	}
}

// lostPlatform reports whether now lacks a platform was has
func lostPlatform(was, now grant) bool {
	for id := range was.platforms {
		if !now.platforms[id] {
			return true
		}
	}
	return false
}

// lostRoutes lists the routes was reaches that now are gone or lead somewhere else
func lostRoutes(was, now grant) map[string]bool {
	lost := map[string]bool{}
	for id, dest := range was.routes {
		if now.routes[id] != dest {
			lost[id] = true
		}
	}
	return lost
}

// withoutRoute returns the user with every reference to a route removed, and whether it had any
func withoutRoute(u providers.User, id string) (providers.User, bool) {
	changed := slices.Contains(u.Routes.Allowed, id) || slices.Contains(u.Routes.Disallowed, id)
	if _, ok := u.Routes.Overrides[id]; ok {
		changed = true
	}
	if !changed {
		return u, false
	}

	u.Routes.Allowed = slices.DeleteFunc(slices.Clone(u.Routes.Allowed), func(r string) bool { return r == id })
	u.Routes.Disallowed = slices.DeleteFunc(slices.Clone(u.Routes.Disallowed), func(r string) bool { return r == id })
	if u.Routes.Overrides != nil {
		u.Routes.Overrides = maps.Clone(u.Routes.Overrides)
		delete(u.Routes.Overrides, id)
	}
	return u, true
}
