package providers

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/theairblow/turnable/pkg/common"
)

// JSONProvider represents a Provider from a JSON file
type JSONProvider struct {
	store // routes and users loaded from the file

	saveMu sync.Mutex // serializes writes to the file
	path   string     // resolved path to the backing JSON file
}

// JSONProviderConfig represents JSONProvider configuration
type JSONProviderConfig struct {
	Path string `json:"path"` // Path to JSON file
}

// ID returns the unique ID of this provider
func (j *JSONProvider) ID() string {
	return "json"
}

// Update updates or initializes provider configuration
func (j *JSONProvider) Update(config json.RawMessage) error {
	var cfg JSONProviderConfig
	if err := json.Unmarshal(config, &cfg); err != nil {
		return fmt.Errorf("failed to parse JSON provider config: %w", err)
	}

	storeData, err := os.ReadFile(cfg.Path)
	if err != nil {
		return fmt.Errorf("failed to read store json file: %w", err)
	}

	if err := j.load(storeData); err != nil {
		return err
	}

	j.saveMu.Lock()
	j.path = cfg.Path
	j.saveMu.Unlock()
	return nil
}

// ToJSON serializes provider config to config JSON
func (j *JSONProvider) ToJSON() (json.RawMessage, error) {
	j.saveMu.Lock()
	defer j.saveMu.Unlock()

	data := struct {
		Type string `json:"type"`
		JSONProviderConfig
	}{
		Type:               j.ID(),
		JSONProviderConfig: JSONProviderConfig{Path: j.path},
	}

	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal provider config: %w", err)
	}

	return jsonBytes, nil
}

// save writes the current contents to the backing JSON file
func (j *JSONProvider) save() error {
	j.saveMu.Lock()
	defer j.saveMu.Unlock()

	if j.path == "" {
		return fmt.Errorf("json provider path not set")
	}

	b, err := json.MarshalIndent(j.dump(), "", "  ")
	if err != nil {
		return fmt.Errorf("marshal json provider data: %w", err)
	}

	if err := common.WriteFileAtomic(j.path, b, 0o640); err != nil {
		return fmt.Errorf("write json provider file: %w", err)
	}

	return nil
}

// AddRoute adds or updates a route
func (j *JSONProvider) AddRoute(route *Route) error {
	if err := j.addRoute(route); err != nil {
		return err
	}

	return j.save()
}

// AddUser adds or updates a user
func (j *JSONProvider) AddUser(user *User) error {
	if err := j.addUser(user); err != nil {
		return err
	}

	return j.save()
}

// DeleteRoute removes a route by ID
func (j *JSONProvider) DeleteRoute(id string) error {
	if err := j.deleteRoute(id); err != nil {
		return err
	}

	return j.save()
}

// DeleteUser removes a user by UUID
func (j *JSONProvider) DeleteUser(uuid string) error {
	if err := j.deleteUser(uuid); err != nil {
		return err
	}

	return j.save()
}

// Stop stops the provider connection
func (j *JSONProvider) Stop() error {
	return nil
}
