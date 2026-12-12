package config

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
)

const (
	urlPrefix      = "turnable://" // Scheme of client config URLs
	maxURLConfigSz = 1 << 20       // Largest accepted client config after decompression
)

// ClientConfig represents a client config
type ClientConfig struct {
	Type    string                  `json:"type,omitempty"` // Connection type, relay when empty
	Servers map[string]ClientServer `json:"servers"`        // Servers the user may connect to by ID
	UUID    string                  `json:"uuid"`           // User's unique UUID
	Routes  map[string]ClientRoute  `json:"routes"`         // Tunnel routes by ID
	Name    string                  `json:"name,omitempty"` // Display name
}

// ClientServer represents a server a client may connect to
type ClientServer struct {
	Platforms PlatformMap `json:"platforms"`         // Ways of reaching the server by entry ID, in declaration order
	PubKey    string      `json:"pub_key,omitempty"` // Public key of the server
	Gateway   string      `json:"gateway"`           // Gateway's IP and port
	Cloak     string      `json:"cloak,omitempty"`   // Cloak applied to every peer, none when empty
	Fallback  Fallback    `json:"fallback"`          // Platform retry and fallback behavior
}

// Fallback configures how a client retries a platform and falls back to another one
type Fallback struct {
	Retries        int  `json:"retries,omitempty"`         // Failed attempts on one platform before trying another, -1 retries forever
	RandomizeOrder bool `json:"randomize_order,omitempty"` // Break priority ties randomly instead of by declaration order
}

// ClientRoute represents one tunnel route
type ClientRoute struct {
	Socket   string `json:"socket"`              // Socket protocol to use
	PortHint int    `json:"port_hint,omitempty"` // Local port to listen on, 0 for none
	Name     string `json:"name,omitempty"`      // Display name
}

// ConnType returns the connection type
func (c ClientConfig) ConnType() string {
	if c.Type == "" {
		return TypeRelay
	}

	return c.Type
}

// RouteIDs returns the route IDs in session order
func (c ClientConfig) RouteIDs() []string {
	return sortedKeys(c.Routes)
}

// ServerIDs returns the server IDs in session order
func (c ClientConfig) ServerIDs() []string {
	return sortedKeys(c.Servers)
}

// ParseClientConfig parses a client config from JSON or a turnable:// URL
func ParseClientConfig(raw []byte) (*ClientConfig, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, errors.New("empty configuration string")
	}

	if bytes.HasPrefix(raw, []byte(urlPrefix)) {
		blob := strings.TrimPrefix(string(raw), urlPrefix)
		compressed, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(blob, "="))
		if err != nil {
			return nil, fmt.Errorf("failed to parse URL: %w", err)
		}

		raw, err = io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(compressed)), maxURLConfigSz))
		if err != nil {
			return nil, fmt.Errorf("failed to parse URL: %w", err)
		}
	}

	var cfg ClientConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %w", err)
	}

	return &cfg, nil
}

// ToJSON serializes the config to a JSON string
func (c ClientConfig) ToJSON(indented bool) ([]byte, error) {
	if indented {
		return json.MarshalIndent(c, "", "    ")
	}

	return json.Marshal(c)
}

// ToURL serializes the config to a turnable:// URL holding the compressed JSON
func (c ClientConfig) ToURL() (string, error) {
	raw, err := c.ToJSON(false)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(raw); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}

	return urlPrefix + base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

// Validate validates the config
func (c ClientConfig) Validate() error {
	connType := c.ConnType()
	if connType != TypeRelay && connType != TypeDirect {
		return fmt.Errorf("invalid type: %s (must be relay or direct)", connType)
	}

	if connType == TypeDirect {
		if c.UUID != DirectUserUUID {
			return fmt.Errorf("invalid user UUID: %s (must be %s for warning purposes)", c.UUID, DirectUserUUID)
		}
	} else if _, err := uuid.Parse(c.UUID); err != nil {
		return fmt.Errorf("invalid user uuid: %s", c.UUID)
	}

	if len(c.Routes) == 0 {
		return errors.New("at least one route is required")
	}

	if err := c.validateRoutes(connType); err != nil {
		return err
	}

	if len(c.Servers) == 0 {
		return errors.New("at least one server is required")
	}

	for _, id := range sortedKeys(c.Servers) {
		if err := c.validateServer(id, c.Servers[id], connType); err != nil {
			return fmt.Errorf("server %s: %w", id, err)
		}
	}

	return nil
}

// validateRoutes checks every route and their combination
func (c ClientConfig) validateRoutes(connType string) error {
	ids := c.RouteIDs()
	for _, id := range ids {
		route := c.Routes[id]
		if common.IsNullOrWhiteSpace(id) {
			return errors.New("route id must not be empty")
		}

		switch route.Socket {
		case "tcp", "udp":
		default:
			return fmt.Errorf("route %s: invalid socket %q (must be tcp or udp)", id, route.Socket)
		}

		if route.PortHint < 0 || route.PortHint > 65535 {
			return fmt.Errorf("route %s: invalid port hint: %d", id, route.PortHint)
		}
	}

	if connType == TypeDirect {
		route := c.Routes[ids[0]]
		if len(ids) != 1 || route.Socket != "udp" {
			return errors.New("there must only be one route with socket=udp")
		}
	}

	return nil
}

// validateServer checks a server and its platform entries
func (c ClientConfig) validateServer(id string, s ClientServer, connType string) error {
	if common.IsNullOrWhiteSpace(id) {
		return errors.New("server id must not be empty")
	}

	if s.Platforms.Len() == 0 {
		return errors.New("at least one platform is required")
	}

	if err := validateHostPort("gateway", s.Gateway); err != nil {
		return err
	}

	if err := validateRetries(s.Fallback.Retries); err != nil {
		return err
	}

	if connType == TypeRelay {
		if err := ValidatePubKey(s.PubKey); err != nil {
			return err
		}
	}

	if s.Cloak != "" && !common.CloaksHolder.Exists(s.Cloak) {
		return fmt.Errorf("invalid cloak: %s", s.Cloak)
	}

	return validateEntries(s.Platforms)
}

// Choice identifies one server and platform entry a client may connect through
type Choice struct {
	ServerID string // Server ID
	EntryID  string // Platform entry ID
}

// Entry returns the platform entry a choice refers to
func (c ClientConfig) Entry(choice Choice) PlatformEntry {
	entry, _ := c.Servers[choice.ServerID].Platforms.Get(choice.EntryID)
	return entry
}

// Choices lists every data platform of every server in declaration order
func (c ClientConfig) Choices() []Choice {
	var out []Choice
	for _, serverID := range sortedKeys(c.Servers) {
		for _, entryID := range c.Servers[serverID].Platforms.IDs() {
			if entry, _ := c.Servers[serverID].Platforms.Get(entryID); entry.SignalingOnly {
				continue
			}
			out = append(out, Choice{ServerID: serverID, EntryID: entryID})
		}
	}

	return out
}

// TargetRoute represents a route of a resolved target
type TargetRoute struct {
	ID          string // Route ID
	ClientRoute        // Route settings
}

// ClientTarget represents a client config resolved to one server and platform entry
type ClientTarget struct {
	Type     string        // Connection type
	ServerID string        // Selected server ID
	EntryID  string        // Selected platform entry ID
	Server   ClientServer  // Selected server
	Entry    PlatformEntry // Selected platform entry
	UserUUID string        // User's unique UUID
	Routes   []TargetRoute // Routes in session order
	Name     string        // Display name
}

// platformsByPriority orders a server's data platforms by priority, highest first
func (c ClientConfig) platformsByPriority(serverID string) []string {
	server := c.Servers[serverID]
	ids := server.Platforms.IDs()

	ids = slices.DeleteFunc(ids, func(id string) bool {
		entry, _ := server.Platforms.Get(id)
		return entry.SignalingOnly
	})

	priority := func(id string) int {
		entry, _ := server.Platforms.Get(id)
		return entry.Priority
	}

	sort.SliceStable(ids, func(i, j int) bool { return priority(ids[i]) > priority(ids[j]) })

	if server.Fallback.RandomizeOrder {
		for i := 0; i < len(ids); {
			j := i + 1
			for j < len(ids) && priority(ids[j]) == priority(ids[i]) {
				j++
			}
			rand.Shuffle(j-i, func(a, b int) { ids[i+a], ids[i+b] = ids[i+b], ids[i+a] })
			i = j
		}
	}

	return ids
}

// choicesByPriority lists choices by priority, limited to one server when serverFilter is set
func (c ClientConfig) choicesByPriority(serverFilter string) []Choice {
	var out []Choice
	for _, serverID := range sortedKeys(c.Servers) {
		if serverFilter != "" && serverID != serverFilter {
			continue
		}
		for _, entryID := range c.platformsByPriority(serverID) {
			out = append(out, Choice{ServerID: serverID, EntryID: entryID})
		}
	}

	return out
}

// PlatformSpec orders platforms to try from a comma-separated list, @ standing for the rest
func (c ClientConfig) PlatformSpec(serverID, spec string) ([]Choice, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "@"
	}

	byEntry := map[string][]Choice{}
	for _, ch := range c.Choices() {
		if serverID != "" && ch.ServerID != serverID {
			continue
		}
		byEntry[ch.EntryID] = append(byEntry[ch.EntryID], ch)
	}
	if len(byEntry) == 0 {
		return nil, fmt.Errorf("no server matches %q", serverID)
	}

	tokens := strings.Split(spec, ",")
	listed := map[string]bool{}
	for _, tok := range tokens {
		if tok = strings.TrimSpace(tok); tok != "" && tok != "@" {
			listed[tok] = true
		}
	}

	seen := map[Choice]bool{}
	var order []Choice
	expanded := false

	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		switch {
		case tok == "":
			continue
		case tok == "@":
			if expanded {
				continue
			}
			expanded = true
			for _, ch := range c.choicesByPriority(serverID) {
				if listed[ch.EntryID] || seen[ch] {
					continue
				}
				seen[ch] = true
				order = append(order, ch)
			}
		default:
			matches, ok := byEntry[tok]
			if !ok {
				return nil, fmt.Errorf("no platform matches %q", tok)
			}
			for _, ch := range matches {
				if seen[ch] {
					continue
				}
				seen[ch] = true
				order = append(order, ch)
			}
		}
	}

	if len(order) == 0 {
		return nil, fmt.Errorf("no platform matches %q", spec)
	}

	return order, nil
}

// ResolveChoice resolves one concrete choice into a client target
func (c ClientConfig) ResolveChoice(choice Choice) (*ClientTarget, error) {
	server, ok := c.Servers[choice.ServerID]
	if !ok {
		return nil, fmt.Errorf("unknown server %q", choice.ServerID)
	}

	entry, ok := server.Platforms.Get(choice.EntryID)
	if !ok {
		return nil, fmt.Errorf("unknown platform %q on server %q", choice.EntryID, choice.ServerID)
	}

	target := &ClientTarget{
		Type:     c.ConnType(),
		ServerID: choice.ServerID,
		EntryID:  choice.EntryID,
		Server:   server,
		Entry:    entry,
		UserUUID: c.UUID,
		Name:     c.Name,
	}

	for _, id := range c.RouteIDs() {
		target.Routes = append(target.Routes, TargetRoute{ID: id, ClientRoute: c.Routes[id]})
	}

	return target, nil
}

// Switcher returns the first target and a function picking the next when retries run out
func (c ClientConfig) Switcher(serverID, spec string, forcePlatform bool, retriesOverride *int) (first *ClientTarget, next func(exhausted *ClientTarget) (*ClientTarget, error), err error) {
	order, err := c.PlatformSpec(serverID, spec)
	if err != nil {
		return nil, nil, err
	}

	resolve := func(choice Choice) (*ClientTarget, error) {
		target, err := c.ResolveChoice(choice)
		if err != nil {
			return nil, err
		}
		if retriesOverride != nil {
			target.Server.Fallback.Retries = *retriesOverride
		}
		return target, nil
	}

	first, err = resolve(order[0])
	if err != nil {
		return nil, nil, err
	}

	if forcePlatform {
		return first, func(*ClientTarget) (*ClientTarget, error) { return first, nil }, nil
	}

	idx := 0
	return first, func(*ClientTarget) (*ClientTarget, error) {
		idx = (idx + 1) % len(order)
		return resolve(order[idx])
	}, nil
}

// PortHints returns the local port hint of every route, moving duplicates to the next free port
func (t *ClientTarget) PortHints() (ports []int, warnings []string) {
	used := map[int]bool{}
	ports = make([]int, len(t.Routes))
	for i, route := range t.Routes {
		port := route.PortHint
		for port != 0 && used[port] {
			port++
		}

		if port > 65535 {
			port = 0
		}

		if port != 0 && port != route.PortHint {
			warnings = append(warnings, fmt.Sprintf("route %s: port hint %d is already used, using %d", route.ID, route.PortHint, port))
		}

		used[port] = true
		ports[i] = port
	}

	return ports, warnings
}

// Config returns the single-choice client config the target was resolved from
func (t *ClientTarget) Config() ClientConfig {
	routes := make(map[string]ClientRoute, len(t.Routes))
	for _, r := range t.Routes {
		routes[r.ID] = r.ClientRoute
	}

	server := t.Server
	server.Platforms = NewPlatformMap()
	server.Platforms.Set(t.EntryID, t.Entry)
	return ClientConfig{
		Type:    t.Type,
		Servers: map[string]ClientServer{t.ServerID: server},
		UUID:    t.UserUUID,
		Routes:  routes,
		Name:    t.Name,
	}
}

// Validate validates the target
func (t *ClientTarget) Validate() error {
	return t.Config().Validate()
}
