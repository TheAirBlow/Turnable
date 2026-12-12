package providers

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strconv"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
)

// Provider represents a Route and User provider
type Provider interface {
	ID() string                          // Returns the unique ID of this provider
	Update(config json.RawMessage) error // Updates or initializes provider configuration
	ToJSON() (json.RawMessage, error)    // Serializes provider config to config JSON
	GetRoute(id string) (*Route, error)  // Fetches a Route based on its ID
	GetUser(uuid string) (*User, error)  // Fetches a User based on their UUID
	AddRoute(route *Route) error         // Adds or updates a route
	AddUser(user *User) error            // Adds or updates a user
	DeleteRoute(id string) error         // Removes a route by ID
	DeleteUser(uuid string) error        // Removes a user by UUID
	GetAllRoutes() []Route               // Fetches all available routes
	GetAllUsers() []User                 // Fetches all available users
	Stop() error                         // Stops the provider connection
}

// Access represents a per-user allowlist, denylist and set of overrides for routes or platform entries
type Access struct {
	Allowed    []string                   `json:"allowed,omitempty"`    // IDs made available even when not public
	Disallowed []string                   `json:"disallowed,omitempty"` // IDs made unavailable even when public
	Overrides  map[string]json.RawMessage `json:"overrides,omitempty"`  // JSON merge patches by ID, applied to generated client configs
}

// Allows reports whether an ID is available to the user; the denylist wins over the allowlist, which wins over public
func (a Access) Allows(id string, public bool) bool {
	if slices.Contains(a.Disallowed, id) {
		return false
	}

	return public || slices.Contains(a.Allowed, id)
}

// User represents a VPN user
type User struct {
	UUID    string            `json:"-"`                 // Unique UUID of this user, the key in the provider
	Routes  Access            `json:"routes,omitzero"`   // Route access
	Servers map[string]Access `json:"servers,omitempty"` // Platform entry access by server ID
}

// Validate validates the User
func (u *User) Validate() error {
	if _, err := uuid.Parse(u.UUID); err != nil {
		return fmt.Errorf("invalid user uuid: %s", u.UUID)
	}

	for id, patch := range u.Routes.Overrides {
		if err := ValidateRouteOverride(patch); err != nil {
			return fmt.Errorf("user %s: override of route %s: %w", u.UUID, id, err)
		}
	}

	return nil
}

// NameMultiple controls how a route's name is combined with others in a multi-route config
type NameMultiple struct {
	Strategy  string `json:"strategy,omitempty"`  // concat, force or first
	Delimiter string `json:"delimiter,omitempty"` // Separator used by concat
	Priority  int    `json:"priority,omitempty"`  // The config of the route with the highest priority decides the strategy
	Override  string `json:"override,omitempty"`  // Name used by force
}

// Name represents a route's display name
type Name struct {
	Singular string        // Name when a config holds only this route
	Multiple *NameMultiple // How to combine names when a config holds several routes
}

// IsZero reports whether the name is empty
func (n Name) IsZero() bool {
	return n.Singular == "" && n.Multiple == nil
}

// UnmarshalJSON accepts either a plain string or an object
func (n *Name) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*n = Name{Singular: s}
		return nil
	}

	var obj struct {
		Singular string        `json:"singular"`
		Multiple *NameMultiple `json:"multiple"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}

	*n = Name{Singular: obj.Singular, Multiple: obj.Multiple}
	return nil
}

// MarshalJSON writes a plain string when there is no multi-route behavior
func (n Name) MarshalJSON() ([]byte, error) {
	if n.Multiple == nil {
		return json.Marshal(n.Singular)
	}

	return json.Marshal(struct {
		Singular string        `json:"singular,omitempty"`
		Multiple *NameMultiple `json:"multiple"`
	}{n.Singular, n.Multiple})
}

// Name combination strategies
const (
	StrategyConcat = "concat" // Join the names of all routes
	StrategyForce  = "force"  // Use a fixed name
	StrategyFirst  = "first"  // Use the name of the highest priority route
)

// Route represents a tunnel route
type Route struct {
	ID        string `json:"-"`                   // Unique ID of this route, the key in the provider
	Target    string `json:"target"`              // IP address and port of the destination
	Socket    string `json:"socket"`              // Socket protocol to use
	Transport string `json:"transport,omitempty"` // Transport protocol to use
	PortHint  int    `json:"port_hint,omitempty"` // Local port suggested to clients, 0 for none
	Name      Name   `json:"name,omitzero"`       // Display name
	Public    bool   `json:"public,omitempty"`    // Available to all users without being listed for them
}

// Address returns the IP address of the destination
func (r Route) Address() string {
	host, _, _ := net.SplitHostPort(r.Target)
	return host
}

// Port returns the port of the destination
func (r Route) Port() int {
	_, port, _ := net.SplitHostPort(r.Target)
	n, _ := strconv.Atoi(port)
	return n
}

// Validate validates the Route
func (r *Route) Validate() error {
	switch r.Socket {
	case "tcp", "udp":
		// OK
	default:
		return fmt.Errorf("route %q has invalid socket type %q (must be tcp or udp)", r.ID, r.Socket)
	}

	if r.Transport == "" {
		r.Transport = "mpath"
	}

	if r.Transport != "mpath" && !common.TransportsHolder.Exists(r.Transport) {
		return fmt.Errorf("route %q has invalid transport: %s", r.ID, r.Transport)
	}

	if r.Socket == "tcp" && r.Transport == "none" {
		return fmt.Errorf("transport is required for tcp to work reliably")
	}

	host, port, err := net.SplitHostPort(r.Target)
	if err != nil {
		return fmt.Errorf("route %q has invalid target %q (expected IP:port)", r.ID, r.Target)
	}

	if net.ParseIP(host) == nil {
		return fmt.Errorf("route %q has invalid target address: %s", r.ID, host)
	}

	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("route %q has invalid target port: %s", r.ID, port)
	}

	if r.PortHint < 0 || r.PortHint > 65535 {
		return fmt.Errorf("route %q has invalid port hint: %d", r.ID, r.PortHint)
	}

	if m := r.Name.Multiple; m != nil {
		switch m.Strategy {
		case "", StrategyConcat, StrategyFirst:
		case StrategyForce:
			if m.Override == "" {
				return fmt.Errorf("route %q uses strategy force without an override", r.ID)
			}
		default:
			return fmt.Errorf("route %q has invalid name strategy: %s", r.ID, m.Strategy)
		}
	}

	return nil
}

// ValidateRouteOverride checks that a per-user patch only touches overridable route fields
func ValidateRouteOverride(patch json.RawMessage) error {
	var p map[string]json.RawMessage
	if err := json.Unmarshal(patch, &p); err != nil {
		return fmt.Errorf("override must be a JSON object: %w", err)
	}

	for key := range p {
		if key != "port_hint" && key != "name" {
			return fmt.Errorf("%q cannot be overridden", key)
		}
	}

	return nil
}

// WithOverride returns a copy of the route with a per-user merge patch applied
func (r Route) WithOverride(patch json.RawMessage) (Route, error) {
	if len(patch) == 0 {
		return r, nil
	}

	base, err := json.Marshal(r)
	if err != nil {
		return r, err
	}

	merged, err := common.MergePatch(base, patch)
	if err != nil {
		return r, err
	}

	out := Route{ID: r.ID}
	if err := json.Unmarshal(merged, &out); err != nil {
		return r, err
	}

	return out, nil
}

// Providers represents a Provider registry
var Providers = common.NewRegistry[Provider]()

// GetProvider fetches a Provider by its string ID
func GetProvider(name string) (Provider, error) {
	return Providers.Get(name)
}

// ListProviders lists all Provider string IDs
func ListProviders() []string {
	return Providers.List()
}

// ProviderExists checks whether a Provider with specified string ID exists
func ProviderExists(name string) bool {
	return Providers.Exists(name)
}
