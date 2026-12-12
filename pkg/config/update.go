package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/theairblow/turnable/pkg/config/providers"
)

const hashSize = 16 // Bytes of the config hash kept in its hex form

// ClientUpdate is the part of a client config a server keeps current for the clients connected to it
type ClientUpdate struct {
	Server ClientServer           `json:"server"`         // The server the client is connected to
	Routes map[string]ClientRoute `json:"routes"`         // Routes of the client, by ID
	Name   string                 `json:"name,omitempty"` // Display name
}

// Hash returns a short digest of the update, equal for equal contents however they were serialized
func (u ClientUpdate) Hash() (string, error) {
	raw, err := json.Marshal(u)
	if err != nil {
		return "", err
	}

	// A round trip through a generic value sorts keys and compacts raw platform sections
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return "", err
	}
	if raw, err = json.Marshal(generic); err != nil {
		return "", err
	}

	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:hashSize]), nil
}

// Update returns the update describing this config as seen from one server
func (c ClientConfig) Update(serverID string) ClientUpdate {
	return ClientUpdate{Server: c.Servers[serverID], Routes: c.Routes, Name: c.Name}
}

// Apply returns a copy of the config with a server's update applied
func (c ClientConfig) Apply(serverID string, u ClientUpdate) (ClientConfig, error) {
	if _, ok := c.Servers[serverID]; !ok {
		return c, fmt.Errorf("unknown server %q", serverID)
	}

	out := c
	out.Name = u.Name
	out.Servers = make(map[string]ClientServer, len(c.Servers))
	for id, server := range c.Servers {
		out.Servers[id] = server
	}
	out.Servers[serverID] = u.Server

	// The route set is fixed by the session, only the settings of its routes follow the server
	out.Routes = make(map[string]ClientRoute, len(c.Routes))
	for id, route := range c.Routes {
		if updated, ok := u.Routes[id]; ok {
			route = updated
		}
		out.Routes[id] = route
	}

	if err := out.Validate(); err != nil {
		return c, fmt.Errorf("updated config is invalid: %w", err)
	}

	return out, nil
}

// BuildClientUpdate builds the update of a user who holds the given routes on this server
func (s ServerConfig) BuildClientUpdate(serverID string, provider providers.Provider, userUUID string, routeIDs []string) (ClientUpdate, error) {
	user, err := provider.GetUser(userUUID)
	if err != nil {
		return ClientUpdate{}, fmt.Errorf("failed to resolve user: %w", err)
	}

	entries := s.AccessibleEntries(serverID, user)
	if len(entries) == 0 {
		return ClientUpdate{}, errors.New("user has no accessible platform")
	}

	server, err := s.clientServer(serverID, user, entries)
	if err != nil {
		return ClientUpdate{}, err
	}

	update := ClientUpdate{Server: server, Routes: make(map[string]ClientRoute, len(routeIDs))}
	ordered := make([]providers.Route, 0, len(routeIDs))
	for _, id := range slices.Sorted(slices.Values(routeIDs)) {
		route, err := provider.GetRoute(id)
		if err != nil {
			return ClientUpdate{}, fmt.Errorf("failed to resolve route %s: %w", id, err)
		}
		if !user.Routes.Allows(route.ID, route.Public) {
			return ClientUpdate{}, fmt.Errorf("user %s is not authorized for route %s", user.UUID, route.ID)
		}

		patched, err := patchRoute(*route, user)
		if err != nil {
			return ClientUpdate{}, err
		}

		update.Routes[id] = clientRoute(patched)
		ordered = append(ordered, patched)
	}

	update.Name = ResolveName(ordered)
	return update, nil
}
