package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/signal"
)

// ServersConfig represents the configs of all servers and provides easy access to users and routes
type ServersConfig struct {
	Servers   map[string]ServerConfig    `json:"servers"`   // Named list of servers to run
	Providers map[string]json.RawMessage `json:"providers"` // Named list of all providers
}

// ServerConfig represents a server config
type ServerConfig struct {
	Type       string      `json:"type,omitempty"`    // Connection type, relay when empty
	Provider   string      `json:"provider"`          // Provider ID
	Public     bool        `json:"public,omitempty"`  // Available to all users without being listed for them
	Platforms  PlatformMap `json:"platforms"`         // Ways of reaching the server by entry ID, in declaration order
	PubKey     string      `json:"pub_key"`           // Public key
	PrivKey    string      `json:"priv_key"`          // Private key
	ListenAddr string      `json:"listen_addr"`       // Address to listen on, as IP:port
	Gateway    string      `json:"gateway,omitempty"` // Address clients connect to, the port defaults to the listening port
	Cloak      string      `json:"cloak,omitempty"`   // Cloak applied to every peer, none when empty
	Grace      string      `json:"grace,omitempty"`   // How long a session that lost every peer waits for its client, a duration like 1m, 1m when empty
	Fallback   Fallback    `json:"fallback"`          // Default platform retry and fallback behavior handed to clients, see ClientServer
}

// ProviderConfig represents provider configuration options
type ProviderConfig struct {
	Type string `json:"type"` // Provider type
}

// ParseServersConfig parses the servers config JSON
func ParseServersConfig(raw []byte) (ServersConfig, error) {
	var target ServersConfig
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return target, fmt.Errorf("empty configuration string")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&target); err != nil {
		return target, fmt.Errorf("failed to parse JSON: %w", err)
	}

	return target, nil
}

// ParseServerConfig parses and strictly decodes a single server config from JSON
func ParseServerConfig(raw []byte) (*ServerConfig, error) {
	var cfg ServerConfig
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %w", err)
	}

	return &cfg, nil
}

// GetServerConfig returns the server config for specified server ID
func (s *ServersConfig) GetServerConfig(id string) (*ServerConfig, error) {
	cfg, ok := s.Servers[id]
	if !ok {
		return nil, fmt.Errorf("server '%s' not found", id)
	}

	return &cfg, nil
}

// GetProvider builds the provider with the given ID without starting it
func (s *ServersConfig) GetProvider(id string) (providers.Provider, error) {
	raw, ok := s.Providers[id]
	if !ok {
		return nil, fmt.Errorf("provider '%s' not found", id)
	}

	var cfg ProviderConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse provider config: %w", err)
	}

	handler, err := common.ProvidersHolder.GetAny(cfg.Type)
	if err != nil {
		return nil, err
	}

	provider, _ := handler.(providers.Provider)
	return provider, nil
}

// ConnType returns the connection type
func (s ServerConfig) ConnType() string {
	if s.Type == "" {
		return TypeRelay
	}

	return s.Type
}

// GatewayAddr returns the host:port clients connect to, or an empty string without a gateway
func (s ServerConfig) GatewayAddr() string {
	if s.Gateway == "" {
		return ""
	}

	if _, _, err := net.SplitHostPort(s.Gateway); err == nil {
		return s.Gateway
	}

	_, port, _ := net.SplitHostPort(s.ListenAddr)
	return net.JoinHostPort(s.Gateway, port)
}

// GraceDuration returns how long a session without peers is kept for its client to come back
func (s ServerConfig) GraceDuration() (time.Duration, error) {
	if s.Grace == "" {
		return signal.DefaultGrace, nil
	}
	d, err := time.ParseDuration(s.Grace)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid grace %q: want a positive duration like 1m", s.Grace)
	}
	return d, nil
}

// Validate validates the config
func (s ServerConfig) Validate() error {
	if s.ConnType() != TypeRelay {
		return fmt.Errorf("connection type %s doesn't support server mode", s.ConnType())
	}

	if common.IsNullOrWhiteSpace(s.Provider) {
		return errors.New("provider is required")
	}

	if s.Platforms.Len() == 0 {
		return errors.New("at least one platform is required")
	}

	if err := validateEntries(s.Platforms); err != nil {
		return err
	}

	needsGateway := false
	for _, id := range s.Platforms.IDs() {
		entry, _ := s.Platforms.Get(id)
		needs, err := entry.NeedsGateway()
		if err != nil {
			return fmt.Errorf("platform %s: %w", id, err)
		}
		needsGateway = needsGateway || needs
	}

	if err := ValidateRetries(s.Fallback.Retries); err != nil {
		return err
	}

	if _, err := s.GraceDuration(); err != nil {
		return err
	}

	if common.IsNullOrWhiteSpace(s.ListenAddr) {
		return errors.New("listen_addr is required")
	}

	if err := validateHostPort("listen addr", s.ListenAddr); err != nil {
		return err
	}

	if needsGateway && s.Gateway == "" {
		return errors.New("gateway is required by a platform that relays through TURN")
	}

	if s.Gateway != "" {
		if err := validateHostPort("gateway", s.GatewayAddr()); err != nil {
			return err
		}
	}

	if s.Cloak != "" && !common.CloaksHolder.Exists(s.Cloak) {
		return fmt.Errorf("invalid cloak: %s", s.Cloak)
	}

	if err := ValidatePubKey(s.PubKey); err != nil {
		return err
	}

	return ValidatePrivKey(s.PrivKey)
}

// ValidateUsers checks every user's references against this server and its provider
func (s ServerConfig) ValidateUsers(serverID string, provider providers.Provider) error {
	routes := map[string]bool{}
	for _, r := range provider.GetAllRoutes() {
		routes[r.ID] = true
	}

	for _, user := range provider.GetAllUsers() {
		if err := s.ValidateUser(serverID, user, routes); err != nil {
			return err
		}
	}

	return nil
}

// ValidateUser checks one user's references against this server and the given route IDs
func (s ServerConfig) ValidateUser(serverID string, user providers.User, routes map[string]bool) error {
	if _, err := uuid.Parse(user.UUID); err != nil {
		return fmt.Errorf("invalid user uuid: %s", user.UUID)
	}

	lists := map[string][]string{"routes.allowed": user.Routes.Allowed, "routes.disallowed": user.Routes.Disallowed}
	for name, ids := range lists {
		for _, id := range ids {
			if !routes[id] {
				return fmt.Errorf("user %s: %s refers to unknown route %q", user.UUID, name, id)
			}
		}
	}

	for id := range user.Routes.Overrides {
		if !routes[id] {
			return fmt.Errorf("user %s: routes.overrides refers to unknown route %q", user.UUID, id)
		}
	}

	if access, ok := user.Servers[serverID]; ok {
		return s.validateAccess(user.UUID, access)
	}

	return nil
}

// validateAccess checks a user's platform entry references for this server
func (s ServerConfig) validateAccess(userUUID string, a providers.Access) error {
	for _, id := range append(append([]string{}, a.Allowed...), a.Disallowed...) {
		if _, ok := s.Platforms.Get(id); !ok {
			return fmt.Errorf("user %s: unknown platform %q", userUUID, id)
		}
	}

	for id, patch := range a.Overrides {
		entry, ok := s.Platforms.Get(id)
		if !ok {
			return fmt.Errorf("user %s: override of unknown platform %q", userUUID, id)
		}

		if err := ValidateEntryOverride(patch); err != nil {
			return fmt.Errorf("user %s: override of platform %s: %w", userUUID, id, err)
		}

		patched, err := entry.WithOverride(patch)
		if err != nil {
			return fmt.Errorf("user %s: override of platform %s: %w", userUUID, id, err)
		}

		if err := patched.Validate(); err != nil {
			return fmt.Errorf("user %s: override of platform %s: %w", userUUID, id, err)
		}
	}

	return nil
}
