package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/signal"
	"github.com/theairblow/turnable/pkg/transport"
)

// Session purposes
const (
	purposeData      = ""          // carries routes
	purposeSignaling = "signaling" // only relays another platform's handshake
)

// Packet IDs of the external signaling namespace
const extSignalRelay byte = 0x01

// authRequest is the client's authorization request, sent once the session keys are set up
type authRequest struct {
	UserUUID   string      `json:"user_uuid"`             // User's unique UUID
	Platform   string      `json:"platform"`              // ID of the platform entry the client connects through
	Purpose    string      `json:"purpose,omitempty"`     // Session purpose, data when empty
	Routes     []authRoute `json:"routes,omitempty"`      // Requested routes in session order
	ConfigHash string      `json:"config_hash,omitempty"` // Hash of the client's config, an update follows on the control channel when it is stale
}

// authRoute is a route requested by an authRequest
type authRoute struct {
	ID     string `json:"id"`     // Route ID
	Socket string `json:"socket"` // Socket protocol the client believes the route has
}

// extSignalRequest asks the server's side of a data platform to answer a relayed handshake
type extSignalRequest struct {
	Platform string `json:"platform"` // ID of the data platform entry
	Request  []byte `json:"request"`  // Platform-defined request
}

// newAuthRequest builds the authorization request of a client target
func newAuthRequest(t *config.ClientTarget) authRequest {
	req := authRequest{UserUUID: t.UserUUID, Platform: t.EntryID, Routes: make([]authRoute, len(t.Routes))}
	for i, r := range t.Routes {
		req.Routes[i] = authRoute{ID: r.ID, Socket: r.Socket}
	}
	return req
}

// sessionInfo is what the server learned about an authorized session
type sessionInfo struct {
	purpose   string
	platform  string
	user      *providers.User
	routes    []providers.Route
	knownHash string // config hash the client reported at authorization, empty when it sent none
}

// sessionInfoKey stores a sessionInfo in signal.Session.Values
const sessionInfoKey = "relay"

// infoOf returns the authorization result attached to a session
func infoOf(s *signal.Session) *sessionInfo {
	v, ok := s.Values.Load(sessionInfoKey)
	if !ok {
		return nil
	}
	return v.(*sessionInfo)
}

// authorize validates an authorization request and attaches the result to the session
func (D *Handler) authorize(s *signal.Session, _ *signal.Link, body []byte) ([]byte, error) {
	var req authRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("failed to parse authorization request: %w", err)
	}
	if common.IsNullOrWhiteSpace(req.UserUUID) {
		return nil, errors.New("authorization request is missing user_uuid")
	}

	user, err := D.provider.GetUser(req.UserUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve user: %w", err)
	}
	entry, err := D.accessibleEntry(user, req.Platform)
	if err != nil {
		return nil, err
	}

	info := &sessionInfo{purpose: req.Purpose, platform: req.Platform, user: user, knownHash: req.ConfigHash}
	switch req.Purpose {
	case purposeSignaling:
		s.HandleRequest(signal.NSExtSignal, extSignalRelay, func(_ *signal.Link, body []byte) ([]byte, error) {
			return D.relayExternalSignaling(user, body)
		})
	case purposeData:
		if entry.SignalingOnly {
			return nil, fmt.Errorf("platform %s only carries signaling", req.Platform)
		}
		if info.routes, err = D.authorizeRoutes(user, req.Routes); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown session purpose %q", req.Purpose)
	}

	s.Values.Store(sessionInfoKey, info)
	return nil, nil
}

// routeIDs lists the IDs of a session's routes
func routeIDs(routes []providers.Route) []string {
	ids := make([]string, len(routes))
	for i, r := range routes {
		ids[i] = r.ID
	}
	return ids
}

// accessibleEntry returns a platform entry of this server when the user may use it
func (D *Handler) accessibleEntry(user *providers.User, entryID string) (config.PlatformEntry, error) {
	entry, ok := D.serverConfig.Platforms.Get(entryID)
	if !ok || !slices.Contains(D.serverConfig.AccessibleEntries(D.serverID, user), entryID) {
		return entry, fmt.Errorf("user %s is not authorized for platform %s", user.UUID, entryID)
	}
	return entry, nil
}

// errRevoked marks a session whose user or platform access is gone
var errRevoked = errors.New("session is no longer authorized")

// recheck returns the current user of a session, or errRevoked when they are gone or lost the session's platform
func (D *Handler) recheck(info *sessionInfo) (*providers.User, error) {
	user, err := D.provider.GetUser(info.user.UUID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errRevoked, err)
	}
	if _, err := D.accessibleEntry(user, info.platform); err != nil {
		return nil, fmt.Errorf("%w: %v", errRevoked, err)
	}
	return user, nil
}

// authorizeStream rechecks the access behind a channel and returns the current user and the session's
// routes with the opened one refreshed to its current socket
func (D *Handler) authorizeStream(info *sessionInfo, st *transport.Stream) (*providers.User, []providers.Route, error) {
	user, err := D.recheck(info)
	if err != nil {
		return nil, nil, err
	}

	idx := st.Route()
	granted := info.routes[idx]
	route, err := D.provider.GetRoute(granted.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to resolve route %q: %w", granted.ID, err)
	}
	if !user.Routes.Allows(route.ID, route.Public) {
		return nil, nil, fmt.Errorf("user %s is not authorized for route %s", user.UUID, route.ID)
	}
	want := "tcp"
	if st.Datagram() {
		want = "udp"
	}
	if route.Socket != want {
		return nil, nil, fmt.Errorf("route %s is a %s route, the channel is %s", route.ID, route.Socket, want)
	}

	routes := slices.Clone(info.routes)
	routes[idx] = *route
	return user, routes, nil
}

// authorizeRoutes resolves the requested routes and checks the user may use each of them.
// The grant follows the provider's current socket, a client with a stale one learns it from the update
// answered with authorization.
func (D *Handler) authorizeRoutes(user *providers.User, requested []authRoute) ([]providers.Route, error) {
	if len(requested) == 0 {
		return nil, errors.New("authorization request has no routes")
	}
	if len(requested) >= int(routeControl) {
		return nil, errors.New("too many routes requested")
	}

	routes := make([]providers.Route, 0, len(requested))
	for i, cr := range requested {
		route, err := D.provider.GetRoute(cr.ID)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve route %d (%q): %w", i, cr.ID, err)
		}
		if !user.Routes.Allows(route.ID, route.Public) {
			return nil, fmt.Errorf("user %s is not authorized for route %s", user.UUID, route.ID)
		}
		routes = append(routes, *route)
	}
	return routes, nil
}
