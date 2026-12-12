package providers

import (
	"encoding/json"
	"fmt"
)

// RawProvider represents a Provider from raw provider config JSON
type RawProvider struct {
	store // routes and users, held in memory only
}

// ID returns the unique ID of this provider
func (j *RawProvider) ID() string {
	return "raw"
}

// Update updates or initializes provider configuration
func (j *RawProvider) Update(config json.RawMessage) error {
	return j.load(config)
}

// ToJSON serializes provider config to config JSON
func (j *RawProvider) ToJSON() (json.RawMessage, error) {
	data := struct {
		Type string `json:"type"`
		storeData
	}{Type: j.ID(), storeData: j.dump()}

	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal provider data: %w", err)
	}

	return jsonBytes, nil
}

// AddRoute adds or updates a route
func (j *RawProvider) AddRoute(route *Route) error {
	return j.addRoute(route)
}

// AddUser adds or updates a user
func (j *RawProvider) AddUser(user *User) error {
	return j.addUser(user)
}

// DeleteRoute removes a route by ID
func (j *RawProvider) DeleteRoute(id string) error {
	return j.deleteRoute(id)
}

// DeleteUser removes a user by UUID
func (j *RawProvider) DeleteUser(uuid string) error {
	return j.deleteUser(uuid)
}

// Stop stops the provider connection
func (j *RawProvider) Stop() error {
	return nil
}
