package config

import (
	"fmt"
	"slices"
	"sync"
)

// Switcher resolves the targets of a client config and follows updates from the server
type Switcher struct {
	mu       sync.Mutex
	cfg      ClientConfig
	serverID string             // Server filter, empty for any
	spec     string             // Platform order spec
	force    bool               // Stay on the first platform when its retries run out
	retries  *int               // Overrides fallback.retries
	order    []Choice           // Platforms in the order they are tried
	idx      int                // Position in order of the current platform
	onChange func(ClientConfig) // Called with the config after every update
}

// Switcher returns a switcher and the first target to connect through
func (c ClientConfig) Switcher(serverID, spec string, forcePlatform bool, retriesOverride *int) (*Switcher, *ClientTarget, error) {
	order, err := c.PlatformSpec(serverID, spec)
	if err != nil {
		return nil, nil, err
	}

	s := &Switcher{cfg: c, serverID: serverID, spec: spec, force: forcePlatform, retries: retriesOverride, order: order}
	first, err := s.resolve(order[0])
	if err != nil {
		return nil, nil, err
	}

	return s, first, nil
}

// OnChange sets the function called with the updated config whenever the server changes it
func (s *Switcher) OnChange(fn func(ClientConfig)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = fn
}

// Config returns the current config
func (s *Switcher) Config() ClientConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// Next returns the target to try once the exhausted one has run out of retries
func (s *Switcher) Next(*ClientTarget) (*ClientTarget, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.force {
		s.idx = (s.idx + 1) % len(s.order)
	}

	return s.resolve(s.order[s.idx])
}

// resolve resolves a choice against the current config, the lock must be held
func (s *Switcher) resolve(choice Choice) (*ClientTarget, error) {
	target, err := s.cfg.ResolveChoice(choice)
	if err != nil {
		return nil, err
	}

	target.RetriesOverride = s.retries
	target.Updated = func(u ClientUpdate) (*ClientTarget, error) { return s.apply(choice, u) }
	return target, nil
}

// apply applies a server's update, returning the refreshed target of the choice that received it
func (s *Switcher) apply(choice Choice, u ClientUpdate) (*ClientTarget, error) {
	s.mu.Lock()
	cfg, err := s.cfg.Apply(choice.ServerID, u)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.cfg = cfg

	if order, err := cfg.PlatformSpec(s.serverID, s.spec); err == nil {
		s.idx = max(slices.Index(order, s.order[s.idx]), 0)
		s.order = order
	}

	target, err := s.resolve(choice)
	onChange := s.onChange
	s.mu.Unlock()

	if onChange != nil {
		onChange(cfg)
	}
	if err != nil {
		return nil, fmt.Errorf("platform is gone from the updated config: %w", err)
	}

	return target, nil
}
