package providers

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/google/uuid"
)

// storeData is the serialized form of a provider's routes and users
type storeData struct {
	Routes map[string]Route `json:"routes"` // Routes by ID
	Users  map[string]User  `json:"users"`  // Users by UUID
}

// store holds the routes and users shared by the built-in providers
type store struct {
	mu     sync.RWMutex     // guards routes and users
	routes map[string]Route // Routes by ID
	users  map[string]User  // Users by UUID
}

// canonicalUUID returns the lowercase hyphenated form of a UUID, anything else as it is
func canonicalUUID(s string) string {
	if u, err := uuid.Parse(s); err == nil {
		return u.String()
	}
	return s
}

// load replaces the contents with the routes and users parsed from data
func (s *store) load(data []byte) error {
	var parsed storeData
	if err := json.Unmarshal(data, &parsed); err != nil {
		return fmt.Errorf("failed to parse provider JSON: %w", err)
	}

	routes := make(map[string]Route, len(parsed.Routes))
	for id, route := range parsed.Routes {
		if id == "" {
			return fmt.Errorf("failed to parse provider JSON: route id is required")
		}

		route.ID = id
		if err := route.Validate(); err != nil {
			return fmt.Errorf("route %s is invalid: %w", id, err)
		}
		routes[id] = route
	}

	users := make(map[string]User, len(parsed.Users))
	for id, user := range parsed.Users {
		user.UUID = canonicalUUID(id)
		if err := user.Validate(); err != nil {
			return fmt.Errorf("user %s is invalid: %w", id, err)
		}
		users[user.UUID] = user
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes = routes
	s.users = users
	return nil
}

// dump returns a copy of the contents in serialized form
func (s *store) dump() storeData {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := storeData{Routes: make(map[string]Route, len(s.routes)), Users: make(map[string]User, len(s.users))}
	for id, r := range s.routes {
		out.Routes[id] = r
	}
	for id, u := range s.users {
		out.Users[id] = u
	}

	return out
}

// GetRoute fetches a Route based on its ID
func (s *store) GetRoute(id string) (*Route, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	route, ok := s.routes[id]
	if !ok {
		return nil, fmt.Errorf("route '%s' not found", id)
	}

	return &route, nil
}

// GetUser fetches a User based on their UUID
func (s *store) GetUser(uuid string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, ok := s.users[canonicalUUID(uuid)]
	if !ok {
		return nil, fmt.Errorf("user '%s' not found", uuid)
	}

	return &user, nil
}

// GetAllRoutes fetches all available routes
func (s *store) GetAllRoutes() []Route {
	s.mu.RLock()
	defer s.mu.RUnlock()

	routes := make([]Route, 0, len(s.routes))
	for _, r := range s.routes {
		routes = append(routes, r)
	}

	return routes
}

// GetAllUsers fetches all available users
func (s *store) GetAllUsers() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()

	users := make([]User, 0, len(s.users))
	for _, u := range s.users {
		users = append(users, u)
	}

	return users
}

// addRoute validates and adds or updates a route
func (s *store) addRoute(route *Route) error {
	if route == nil {
		return fmt.Errorf("route cannot be nil")
	}

	if route.ID == "" {
		return fmt.Errorf("route id is required")
	}

	checked := *route
	if err := checked.Validate(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.routes == nil {
		s.routes = map[string]Route{}
	}
	s.routes[checked.ID] = checked
	return nil
}

// addUser validates and adds or updates a user
func (s *store) addUser(user *User) error {
	if user == nil {
		return fmt.Errorf("user cannot be nil")
	}

	checked := *user
	checked.UUID = canonicalUUID(user.UUID)
	if err := checked.Validate(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users == nil {
		s.users = map[string]User{}
	}
	s.users[checked.UUID] = checked
	return nil
}

// deleteRoute removes a route by ID
func (s *store) deleteRoute(id string) error {
	if id == "" {
		return fmt.Errorf("route id is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.routes[id]; !ok {
		return fmt.Errorf("route '%s' not found", id)
	}

	delete(s.routes, id)
	return nil
}

// deleteUser removes a user by UUID
func (s *store) deleteUser(uuid string) error {
	if uuid == "" {
		return fmt.Errorf("user uuid is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	uuid = canonicalUUID(uuid)
	if _, ok := s.users[uuid]; !ok {
		return fmt.Errorf("user '%s' not found", uuid)
	}

	delete(s.users, uuid)
	return nil
}
