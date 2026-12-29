package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
)

const (
	urlPrefix      = "turnable://" // Scheme of client config URLs
	maxURLConfigSz = 1 << 20       // Largest accepted binary client config after decompression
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
		data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(blob, "="))
		if err != nil {
			return nil, fmt.Errorf("failed to parse URL: %w", err)
		}

		cfg, err := parseBinary(data)
		if err != nil {
			return nil, fmt.Errorf("failed to parse URL: %w", err)
		}

		return cfg, nil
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

// ToURL serializes the config to a turnable:// URL holding the binary config
func (c ClientConfig) ToURL() (string, error) {
	data, err := c.marshalBinary()
	if err != nil {
		return "", err
	}

	return urlPrefix + base64.RawURLEncoding.EncodeToString(data), nil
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

	needsGateway := false
	for _, entryID := range s.Platforms.IDs() {
		entry, _ := s.Platforms.Get(entryID)
		needs, err := entry.NeedsGateway()
		if err != nil {
			return fmt.Errorf("platform %s: %w", entryID, err)
		}
		needsGateway = needsGateway || needs
	}
	if s.Gateway != "" || needsGateway {
		if err := validateHostPort("gateway", s.Gateway); err != nil {
			return err
		}
	}

	if err := ValidateRetries(s.Fallback.Retries); err != nil {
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

// qualified returns the server/entry form a platform spec uses to name one server's entry
func (c Choice) qualified() string {
	return c.ServerID + "/" + c.EntryID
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

	RetriesOverride *int                                      // Replaces the server's fallback.retries when set
	Updated         func(ClientUpdate) (*ClientTarget, error) // Applies an update from the server, nil when updates are not kept
}

// Retries returns the failed attempts allowed on one platform, -1 retrying forever
func (t *ClientTarget) Retries() int {
	if t.RetriesOverride != nil {
		return *t.RetriesOverride
	}

	return t.Server.Fallback.Retries
}

// Update returns the update describing this target's server and routes
func (t *ClientTarget) Update() ClientUpdate {
	routes := make(map[string]ClientRoute, len(t.Routes))
	for _, r := range t.Routes {
		routes[r.ID] = r.ClientRoute
	}

	return ClientUpdate{Server: t.Server, Routes: routes, Name: t.Name}
}

// platformsByPriority orders a server's data platforms by priority, highest first
func (c ClientConfig) platformsByPriority(serverID string) []string {
	server := c.Servers[serverID]
	ids := slices.DeleteFunc(server.Platforms.IDs(), func(id string) bool {
		entry, _ := server.Platforms.Get(id)
		return entry.SignalingOnly
	})

	return server.orderByPriority(ids)
}

// SignalingOrder lists the platforms that may relay the handshake of another one, signaling_only entries first.
// Each group goes by priority, highest first, and priority ties are shuffled when the server randomizes its order.
func (s ClientServer) SignalingOrder(exclude string) []string {
	var only, rest []string
	for _, id := range s.Platforms.IDs() {
		entry, _ := s.Platforms.Get(id)
		switch {
		case id == exclude:
		case entry.SignalingOnly:
			only = append(only, id)
		default:
			rest = append(rest, id)
		}
	}

	return append(s.orderByPriority(only), s.orderByPriority(rest)...)
}

// orderByPriority sorts entry IDs by priority, highest first, shuffling ties when RandomizeOrder is set
func (s ClientServer) orderByPriority(ids []string) []string {
	priority := func(id string) int {
		entry, _ := s.Platforms.Get(id)
		return entry.Priority
	}

	sort.SliceStable(ids, func(i, j int) bool { return priority(ids[i]) > priority(ids[j]) })

	if s.Fallback.RandomizeOrder {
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

// PlatformSpec orders platforms to try from a comma-separated list.
// An ID is a platform entry ID on any server, or server/entry for one server only.
// @ stands for the rest by priority, !id drops a platform, and listed IDs missing from the config are skipped.
// A spec with no platform to try, like "!id" alone, behaves as if "@" came first.
func (c ClientConfig) PlatformSpec(serverID, spec string) ([]Choice, error) {
	byEntry := map[string][]Choice{}
	for _, ch := range c.Choices() {
		if serverID != "" && ch.ServerID != serverID {
			continue
		}
		byEntry[ch.EntryID] = append(byEntry[ch.EntryID], ch)
		byEntry[ch.qualified()] = append(byEntry[ch.qualified()], ch)
	}
	if len(byEntry) == 0 {
		return nil, fmt.Errorf("no server matches %q", serverID)
	}

	var tokens []string
	excluded := map[string]bool{}
	listed := map[string]bool{}
	for _, tok := range strings.Split(spec, ",") {
		switch tok = strings.TrimSpace(tok); {
		case tok == "":
		case strings.HasPrefix(tok, "!"):
			excluded[strings.TrimSpace(tok[1:])] = true
		default:
			tokens = append(tokens, tok)
			if tok != "@" {
				listed[tok] = true
			}
		}
	}
	if len(tokens) == 0 {
		tokens = []string{"@"}
	}

	seen := map[Choice]bool{}
	var order []Choice
	add := func(ch Choice) {
		if !excluded[ch.EntryID] && !excluded[ch.qualified()] && !seen[ch] {
			seen[ch] = true
			order = append(order, ch)
		}
	}

	expanded := false
	for _, tok := range tokens {
		if tok != "@" {
			for _, ch := range byEntry[tok] {
				add(ch)
			}
			continue
		}

		if expanded {
			continue
		}
		expanded = true
		for _, ch := range c.choicesByPriority(serverID) {
			if !listed[ch.EntryID] && !listed[ch.qualified()] {
				add(ch)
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
