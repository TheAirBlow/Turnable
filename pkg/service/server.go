// Package service runs and controls Turnable instances over an encrypted management protocol.
package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/flags"
	"github.com/theairblow/turnable/pkg/platform/vk"
	pb "github.com/theairblow/turnable/pkg/service/proto"
	"github.com/theairblow/turnable/pkg/subscription"
	"github.com/theairblow/turnable/pkg/version"
)

// Server manages Turnable server or client instances and exposes management via a custom protocol
type Server struct {
	running atomic.Bool  // service is running
	mu      sync.RWMutex // guards instances and providers

	instances map[string]*Instance        // instances by ID
	providers map[string]*ManagedProvider // providers by UUID
	groups    map[string]*Group           // groups by ID

	log   *slog.Logger     // logger
	relay *LogRelayHandler // forwards logs to subscribed clients

	opMu    sync.Mutex // serializes instance lifecycle changes
	groupMu sync.Mutex // serializes saving and deleting groups
	emitMu  sync.Mutex // keeps instance events in the order of the states they carry

	cfg     config.ServiceConfig // service config
	keyPair *KeyPair             // service key pair
	keys    keyring              // client public keys allowed to connect

	persistDir string // directory for persisted state

	listenersMu sync.Mutex     // guards listeners
	listeners   []net.Listener // open control listeners

	connsMu sync.Mutex               // guards conns
	conns   map[*clientConn]struct{} // open client connections

	throttle *throttle // blocks hosts that keep failing the handshake

	stopCh   chan struct{}        // closed when the service stops
	vkEvents chan vk.AccountEvent // changes to the VK accounts waiting to be broadcast
	bgWG     sync.WaitGroup       // background goroutines
}

// ManagedProvider represents a provider with metadata
type ManagedProvider struct {
	UUID     string             // Unique UUID of this provider
	Name     string             // Display name
	Provider providers.Provider // Running provider
	Config   string             // Provider config JSON
}

// eventSendTimeout is how long an instance event may wait for space in a client's write queue
const eventSendTimeout = 5 * time.Second

// providersDir is the persist subdirectory holding provider records
const providersDir = "providers"

// groupsDir is the persist subdirectory holding group records
const groupsDir = "groups"

// flagsDir is the persist subdirectory holding the flags set through the service
const flagsDir = "flags"

// usageDir is the persist subdirectory holding usage not yet collected by a panel
const usageDir = "usage"

const (
	maxConnections             = 256              // service client connections accepted at once
	usageSaveInterval          = 30 * time.Second // how often uncollected usage is written to disk
	retryMinDelay              = 2 * time.Second  // first delay before restarting a failed autostart instance
	retryMaxDelay              = 60 * time.Second // upper bound of the restart delay
	persistDirMode             = 0o700            // persist directory permissions
	persistSubdir              = "service"        // service state directory inside the data directory
	persistFileMode            = 0o600            // persisted file permissions, records can hold keys and tokens
	addVKAccountTimeout        = 30 * time.Second // how long AddVkAccount waits on VK before failing
	refreshVKAccountsTimeout   = 2 * time.Minute  // how long RefreshVkAccounts waits on VK before failing
	serverStartWait            = 10 * time.Second // how long StartServer waits for the server to come up before answering
	subscriptionRequestTimeout = time.Minute      // how long a request waits on a subscription before failing
)

// persistUsageRecord is the on-disk representation of uncollected usage
type persistUsageRecord struct {
	Token uint64                  `json:"token"` // Token of the latest collected batch
	Usage map[string]engine.Usage `json:"usage"` // Usage by user UUID
}

// persistProviderRecord is the on-disk representation of a persisted provider
type persistProviderRecord struct {
	UUID   string          `json:"uuid"`   // Provider UUID
	Name   string          `json:"name"`   // Display name
	Config json.RawMessage `json:"config"` // Provider config
}

// CurrentConfig returns the provider's live config, falling back to the config it was created with
func (mp *ManagedProvider) CurrentConfig() string {
	data, err := mp.Provider.ToJSON()
	if err != nil {
		return mp.Config
	}
	return string(data)
}

// persistRecord is the on-disk representation of a persisted instance
type persistRecord struct {
	ID            string       `json:"id"`                          // Instance ID
	Name          string       `json:"name"`                        // Display name
	Type          string       `json:"type"`                        // Instance type
	Config        string       `json:"config"`                      // Instance config
	ListenAddrs   []string     `json:"listen_addrs,omitempty"`      // Listen addresses
	Autostart     bool         `json:"autostart"`                   // Start with the service
	ProviderUUID  string       `json:"provider_uuid,omitempty"`     // UUID of the provider used
	ServerID      string       `json:"server_id,omitempty"`         // Server ID in user access rules, or server to connect to
	PlatformID    string       `json:"platform_id,omitempty"`       // Platform entry to connect through, clients only
	ForcePlatform bool         `json:"force_platform,omitempty"`    // Never switch away from PlatformID once its retries run out, clients only
	Retries       *int         `json:"retries,omitempty"`           // Overrides every platform's fallback.retries, clients only
	GroupID       string       `json:"group_id,omitempty"`          // Group the instance belongs to
	Link          *persistLink `json:"subscription_link,omitempty"` // Connection of its group's subscription the client follows
	Stopped       bool         `json:"stopped,omitempty"`           // Stopped by an operator, stays stopped on boot
}

// NewServer creates a new Server instance
func NewServer(cfg *config.ServiceConfig) (*Server, error) {
	var kp *KeyPair
	if cfg.PubKey != "" || cfg.PrivKey != "" {
		var err error
		kp, err = NewKeyPair(cfg.PubKey, cfg.PrivKey)
		if err != nil {
			return nil, fmt.Errorf("parse server keypair: %w", err)
		}
	}

	if (len(cfg.AllowedKeys) > 0 || len(cfg.ReadonlyKeys) > 0) && kp == nil {
		return nil, errors.New("allowed client keys require a server keypair")
	}

	var keys keyring
	for _, group := range []struct {
		name string
		src  []string
		dst  *[][]byte
	}{
		{"allowed", cfg.AllowedKeys, &keys.admin},
		{"readonly", cfg.ReadonlyKeys, &keys.readonly},
	} {
		for _, k := range group.src {
			b, err := base64.StdEncoding.DecodeString(k)
			if err != nil {
				return nil, fmt.Errorf("decode %s client key: %w", group.name, err)
			}
			*group.dst = append(*group.dst, b)
		}
	}

	var persistDir string
	if cfg.Persist {
		dataDir := common.DataDir()
		if dataDir == "" {
			return nil, errors.New("persist requires a data directory, set the data_path flag")
		}
		persistDir = filepath.Join(dataDir, persistSubdir)
	}

	relay := newLogRelayHandler(slog.Default().Handler())
	common.SetLogHandler(relay)

	return &Server{
		instances:  make(map[string]*Instance),
		providers:  make(map[string]*ManagedProvider),
		groups:     make(map[string]*Group),
		log:        slog.Default(),
		relay:      relay,
		keyPair:    kp,
		keys:       keys,
		cfg:        *cfg,
		persistDir: persistDir,
		conns:      make(map[*clientConn]struct{}),
		vkEvents:   make(chan vk.AccountEvent, 64),
		throttle:   newThrottle(),
	}, nil
}

// SetLogger changes the slog logger instance
func (s *Server) SetLogger(log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}

	s.log = log
}

// Start starts the service server and restores persisted instances
func (s *Server) Start() error {
	if !s.running.CompareAndSwap(false, true) {
		return errors.New("already running")
	}

	success := false
	defer func() {
		if !success {
			s.running.Store(false)
		}
	}()

	switch {
	case s.keyPair == nil:
		s.log.Warn("service runs without authentication, anyone who can reach its listeners has full control")
	case s.keys.open():
		s.log.Warn("service has no allowed_keys, any client with a keypair can connect")
	}

	s.stopCh = make(chan struct{})

	if s.cfg.ListenAddr != "" {
		err := s.listenTCP(s.cfg.ListenAddr)
		if err != nil {
			return err
		}
	}

	if s.cfg.UnixSocket != "" {
		err := s.listenUnix(s.cfg.UnixSocket)
		if err != nil {
			_ = s.Stop()
			return err
		}
	}

	if s.persistDir != "" {
		s.loadFlags()
		s.loadPersistedProviders()
		s.loadPersistedGroups()
		s.loadPersistedInstances()

		s.bgWG.Add(1)
		go s.usageLoop(s.stopCh)
	}

	s.bgWG.Add(1)
	go s.subscriptionLoop(s.stopCh)

	s.bgWG.Add(1)
	go s.forwardVkAccountEvents(s.stopCh)
	vk.SetAccountObserver(s.queueVkAccountEvent)

	success = true
	return nil
}

// listenTCP accepts service connections on the given TCP address
func (s *Server) listenTCP(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen tcp: %w", err)
	}

	s.listenersMu.Lock()
	s.listeners = append(s.listeners, ln)
	s.listenersMu.Unlock()
	go s.accept(ln)
	return nil
}

// listenUnix accepts service connections on the given Unix socket path
func (s *Server) listenUnix(path string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if c, err := net.Dial("unix", path); err == nil {
			_ = c.Close()
			return fmt.Errorf("listen unix: %s is already in use", path)
		}
		_ = os.Remove(path)
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("listen unix: %w", err)
	}

	s.listenersMu.Lock()
	s.listeners = append(s.listeners, ln)
	s.listenersMu.Unlock()
	go s.accept(ln)
	return nil
}

// IsRunning returns whether the service server is currently running
func (s *Server) IsRunning() bool {
	return s.running.Load()
}

// Stop closes all listeners and client connections and stops all managed instances
func (s *Server) Stop() error {
	if !s.running.CompareAndSwap(true, false) {
		return errors.New("not running")
	}

	close(s.stopCh)
	vk.SetAccountObserver(nil)

	s.listenersMu.Lock()
	for _, ln := range s.listeners {
		_ = ln.Close()
	}

	s.listeners = nil
	s.listenersMu.Unlock()

	s.connsMu.Lock()
	for c := range s.conns {
		_ = c.raw.Close()
	}
	s.connsMu.Unlock()

	s.bgWG.Wait()

	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.Lock()
	instances, provs := s.instances, s.providers
	s.instances = make(map[string]*Instance)
	s.providers = make(map[string]*ManagedProvider)
	s.groups = make(map[string]*Group)
	s.mu.Unlock()

	for _, inst := range instances {
		_ = inst.Stop()
		if s.persistDir != "" && inst.server != nil {
			s.saveUsage(inst)
		}
	}
	for _, mp := range provs {
		_ = mp.Provider.Stop()
	}

	return nil
}

// stopContext returns a context that ends when the service stops or the cancel function is called
func (s *Server) stopContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	stop := s.stopCh
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// trackConn registers a connection unless the service is stopping or full
func (s *Server) trackConn(c *clientConn) bool {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()

	if !s.running.Load() || len(s.conns) >= maxConnections {
		return false
	}

	s.conns[c] = struct{}{}
	return true
}

// untrackConn forgets a closed connection
func (s *Server) untrackConn(c *clientConn) {
	s.connsMu.Lock()
	delete(s.conns, c)
	s.connsMu.Unlock()
}

// accept accepts incoming connections from a listener and serves each one
func (s *Server) accept(ln net.Listener) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			return
		}

		if s.throttle.blocked(hostOf(nc.RemoteAddr())) {
			s.log.Debug("rejected connection from a blocked host", "remote", nc.RemoteAddr())
			_ = nc.Close()
			continue
		}

		c := newClientConn(s, nc)
		if !s.trackConn(c) {
			s.log.Warn("rejected service connection", "remote", nc.RemoteAddr())
			_ = nc.Close()
			continue
		}

		go func() {
			defer s.untrackConn(c)
			c.serve()
		}()
	}
}

// resolveInstanceID returns the provided ID if non-empty, otherwise generates a new UUID
func resolveInstanceID(provided string) (string, error) {
	provided = strings.TrimSpace(provided)
	if provided == "" {
		return uuid.New().String(), nil
	}

	if err := validateID(provided); err != nil {
		return "", fmt.Errorf("invalid instance id: %w", err)
	}

	return provided, nil
}

// validateID ensures an ID is safe to use as a persisted file name
func validateID(id string) error {
	if id == "." || id == ".." || strings.ContainsAny(id, `/\`) || strings.ContainsRune(id, 0) {
		return fmt.Errorf("%q is not allowed", id)
	}
	return nil
}

// resolveServerID returns the provided server ID if non-empty, otherwise "main"
func resolveServerID(provided string) string {
	provided = strings.TrimSpace(provided)
	if provided != "" {
		return provided
	}
	return "main"
}

// retriesPtr converts an optional protobuf retry count to *int
func retriesPtr(v *int32) *int {
	if v == nil {
		return nil
	}

	n := int(*v)
	return &n
}

// retriesInt32 converts a persisted *int retries override back into the optional protobuf int32
func retriesInt32(v *int) *int32 {
	if v == nil {
		return nil
	}

	n := int32(*v)
	return &n
}

// resolveInstanceName returns the provided name if non-empty, otherwise "Unnamed"
func resolveInstanceName(provided string) string {
	provided = strings.TrimSpace(provided)
	if provided != "" {
		return provided
	}
	return "Unnamed"
}

// resolveClientName returns the provided name, the config's display name, or "Unnamed"
func resolveClientName(provided, rawConfig string) string {
	if name := strings.TrimSpace(provided); name != "" {
		return name
	}
	if cfg, err := config.ParseClientConfig([]byte(rawConfig)); err == nil {
		return resolveInstanceName(cfg.Name)
	}
	return "Unnamed"
}

// buildInstance creates the engine of an instance without starting it
func (s *Server) buildInstance(sp instanceSpec) (*Instance, error) {
	inst := &Instance{
		settled:       make(chan struct{}),
		ID:            sp.id,
		name:          sp.name,
		autostart:     sp.autostart,
		config:        sp.config,
		listenAddrs:   sp.listenAddrs,
		serverID:      sp.serverID,
		platformID:    sp.platformID,
		forcePlatform: sp.forcePlatform,
		retries:       sp.retries,
		groupID:       sp.groupID,
		link:          sp.link,
	}

	if !sp.server {
		cli, err := buildClientInstance(sp.config, sp.serverID, sp.platformID, sp.forcePlatform, sp.retries, func(raw string) { s.clientConfigUpdated(inst, 0, raw) })
		if err != nil {
			return nil, err
		}

		cli.SetLogger(s.log.With("client_id", sp.id))
		inst.client = cli
		return inst, nil
	}

	s.mu.RLock()
	mp, ok := s.providers[sp.providerUUID]
	s.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("provider with UUID %q not found", sp.providerUUID)
	}

	srv, err := buildServerInstance(resolveServerID(sp.serverID), sp.config, mp.Provider)
	if err != nil {
		return nil, err
	}

	srv.SetLogger(s.log.With("server_id", sp.id))
	inst.server = srv
	inst.ProviderUUID = sp.providerUUID
	inst.provider = mp.Provider
	return inst, nil
}

// startServer creates and starts a Turnable server instance
func (s *Server) startServer(req *pb.StartServerRequest, providerUUID string) (string, error) {
	id, err := resolveInstanceID(req.InstanceId)
	if err != nil {
		return "", err
	}

	inst, err := s.buildInstance(instanceSpec{
		id:           id,
		name:         resolveInstanceName(req.Name),
		config:       req.Config,
		autostart:    req.Autostart,
		providerUUID: providerUUID,
		serverID:     resolveServerID(req.ServerId),
		server:       true,
	})
	if err != nil {
		return "", err
	}

	if s.persistDir != "" {
		s.loadUsage(inst)
	}

	return id, s.addInstance(inst, true)
}

// restoredMember is the group state of a persisted client instance
type restoredMember struct {
	groupID string            // Group the instance belongs to
	link    *subscriptionLink // Connection it follows, nil when its group is plain
}

// addClient registers a Turnable client instance and connects it when start is set.
// restored carries the group state of a persisted one.
func (s *Server) addClient(req *pb.AddClientRequest, restored *restoredMember, start bool) (string, error) {
	id, err := resolveInstanceID(req.InstanceId)
	if err != nil {
		return "", err
	}

	if req.Retries != nil {
		if err := config.ValidateRetries(int(*req.Retries)); err != nil {
			return "", err
		}
	}

	cfg, g, link, err := s.clientGroup(req, restored)
	if err != nil {
		return "", err
	}

	sp := instanceSpec{
		id:            id,
		name:          resolveClientName(req.Name, cfg),
		config:        cfg,
		autostart:     req.Autostart,
		listenAddrs:   req.ListenAddrs,
		serverID:      req.ServerId,
		platformID:    req.PlatformId,
		forcePlatform: req.ForcePlatform,
		retries:       retriesPtr(req.Retries),
		groupID:       g.ID,
		link:          link,
	}

	inst, err := s.buildInstance(sp)
	if err == nil {
		err = s.addInstance(inst, start)
	}
	if err != nil {
		return "", err
	}

	if restored == nil {
		s.emitGroupEvent(g, pb.GroupEventType_GROUP_EVENT_TYPE_UPDATED)
	}
	return id, nil
}

// startClient connects a client instance that is not already connected or connecting
func (s *Server) startClient(id string) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	inst := s.currentInstance(id)
	switch {
	case inst == nil:
		return fmt.Errorf("instance %q not found", id)
	case inst.server != nil:
		return fmt.Errorf("instance %q is not a client", id)
	}

	switch inst.GetStatus() {
	case pb.InstanceStatus_INSTANCE_STATUS_STARTED, pb.InstanceStatus_INSTANCE_STATUS_STARTING:
		return nil
	}
	return s.replaceLocked(id, nil, 0, nil, true)
}

// clientGroup works out the config and group of a new client.
// Every client belongs to a group, a subscription group supplies the config of the connection picked by subscription_option.
func (s *Server) clientGroup(req *pb.AddClientRequest, restored *restoredMember) (cfg string, g *Group, link *subscriptionLink, err error) {
	cfg = req.Config

	if restored != nil {
		g, err = s.getGroup(s.restoredGroupID(restored.groupID, req.InstanceId))
		if err != nil {
			return "", nil, nil, err
		}
		if g.src != nil {
			link = restored.link
		}
		return cfg, g, link, nil
	}

	if req.GroupId == "" {
		return "", nil, nil, errors.New("group_id is required, every client belongs to a group")
	}
	if g, err = s.getGroup(req.GroupId); err != nil {
		return "", nil, nil, err
	}

	switch {
	case subscription.IsURL([]byte(cfg)):
		return "", nil, nil, errors.New("a subscription URL is not a client config, create a subscription group from it and start the client into that")
	case g.src != nil && strings.TrimSpace(cfg) != "":
		return "", nil, nil, errors.New("a subscription group supplies the config, leave config empty")
	case g.src != nil:
		idx := int(req.SubscriptionOption)
		if req.SubscriptionOptionName != "" {
			if idx, err = g.src.optionIndex(req.SubscriptionOptionName); err != nil {
				return "", nil, nil, err
			}
		}
		opt, err := g.src.option(idx)
		if err != nil {
			return "", nil, nil, err
		}
		return opt.URL, g, newLink(idx, opt), nil
	case strings.TrimSpace(cfg) == "":
		return "", nil, nil, errors.New("config is required")
	}

	return cfg, g, nil, nil
}

// restoredGroupID returns the group a persisted client belongs to, the default group when it has none or it is gone
func (s *Server) restoredGroupID(id, instanceID string) string {
	if id != "" {
		if _, err := s.getGroup(id); err == nil {
			return id
		}
		s.log.Warn("persist: group of an instance is gone, it moves to the default group", "id", instanceID, "group", id)
	}

	return s.ensureDefaultGroup().ID
}

// addInstance registers and saves an instance, then starts it in the background if start is set
func (s *Server) addInstance(inst *Instance, start bool) error {
	s.mu.Lock()
	if _, exists := s.instances[inst.ID]; exists {
		s.mu.Unlock()
		return fmt.Errorf("instance %q already exists", inst.ID)
	}
	if inst.ProviderUUID != "" {
		if _, ok := s.providers[inst.ProviderUUID]; !ok {
			s.mu.Unlock()
			return fmt.Errorf("provider with UUID %q not found", inst.ProviderUUID)
		}
	}
	s.instances[inst.ID] = inst
	s.mu.Unlock()

	if start {
		inst.SetStatus(pb.InstanceStatus_INSTANCE_STATUS_STARTING)
	} else {
		_ = inst.Stop()
		inst.SetStatus(pb.InstanceStatus_INSTANCE_STATUS_STOPPED)
	}

	if s.persistDir != "" {
		if err := s.savePersisted(inst); err != nil {
			s.mu.Lock()
			delete(s.instances, inst.ID)
			s.mu.Unlock()
			_ = inst.Stop()
			return fmt.Errorf("persist instance: %w", err)
		}
	}

	s.emitEvent(inst, pb.InstanceEventType_INSTANCE_EVENT_TYPE_CREATED)
	if start {
		go s.runInstance(inst)
	}
	return nil
}

// runInstance starts an instance and tracks its state until it stops
func (s *Server) runInstance(inst *Instance) {
	err := inst.Start()
	inst.settle()
	if err != nil {
		if errors.Is(err, errInstanceStopped) {
			return
		}

		s.log.Warn("instance start failed", "id", inst.ID, "error", err)
		s.failInstance(inst, err)
		return
	}

	if inst.server != nil {
		inst.attempt.Store(0)
		go s.forwardSessionEvents(inst)
		s.setInstanceStatus(inst, pb.InstanceStatus_INSTANCE_STATUS_STARTED, pb.InstanceEventType_INSTANCE_EVENT_TYPE_STARTED)
		return
	}

	// Clients count as started only while the tunnel is actually connected
	activeChoice := func() config.Choice {
		t := inst.client.ActiveTarget()
		return config.Choice{ServerID: t.ServerID, EntryID: t.EntryID}
	}
	active := activeChoice()
	var last connection.ConnectEvent
	for ev := range inst.client.Events() {
		last = ev
		if inst.Stopped() {
			continue
		}

		changed := false
		if now := activeChoice(); now != active {
			active, changed = now, true
		}

		if ev.Connected {
			inst.attempt.Store(0)
			if inst.GetStatus() != pb.InstanceStatus_INSTANCE_STATUS_STARTED {
				s.setInstanceStatus(inst, pb.InstanceStatus_INSTANCE_STATUS_STARTED, pb.InstanceEventType_INSTANCE_EVENT_TYPE_STARTED)
				continue
			}
		} else {
			if ev.Err != nil && !errors.Is(ev.Err, connection.ErrQuitAfterAuth) && ev.Err.Error() != inst.failure() {
				inst.setFailure(ev.Err.Error())
				changed = true
			}
			if inst.GetStatus() != pb.InstanceStatus_INSTANCE_STATUS_STARTING {
				s.setInstanceStatus(inst, pb.InstanceStatus_INSTANCE_STATUS_STARTING, pb.InstanceEventType_INSTANCE_EVENT_TYPE_UPDATED)
				continue
			}
		}

		if changed {
			s.emitEvent(inst, pb.InstanceEventType_INSTANCE_EVENT_TYPE_UPDATED)
		}
	}

	if errors.Is(last.Err, connection.ErrQuitAfterAuth) {
		s.quitInstance(inst)
		return
	}

	reason := last.Err
	if reason == nil {
		reason = errors.New("client stopped unexpectedly")
	}
	s.log.Warn("client instance stopped unexpectedly", "id", inst.ID, "error", reason)
	s.failInstance(inst, reason)
}

// quitInstance leaves a client that disconnected on purpose stopped, without retrying it
func (s *Server) quitInstance(inst *Instance) {
	s.mu.RLock()
	current := s.instances[inst.ID] == inst
	s.mu.RUnlock()
	if !current || inst.Stopped() {
		return
	}

	s.log.Info("client disconnected after authorizing, quit_after_auth is set", "id", inst.ID)
	if _, err := s.stopInstance(inst.ID, true); err != nil {
		s.log.Warn("failed to stop instance", "id", inst.ID, "error", err)
	}
}

// setInstanceStatus updates a live instance's status and broadcasts the event if it changed
func (s *Server) setInstanceStatus(inst *Instance, status pb.InstanceStatus, event pb.InstanceEventType) {
	if inst.Stopped() || inst.GetStatus() == status {
		return
	}

	if status == pb.InstanceStatus_INSTANCE_STATUS_STARTED {
		inst.setFailure("")
	}

	inst.SetStatus(status)
	s.emitEvent(inst, event)
}

// failInstance marks an instance failed with the reason and schedules a retry when it autostarts
func (s *Server) failInstance(inst *Instance, reason error) {
	if inst.Stopped() {
		return
	}

	inst.setFailure(reason.Error())
	inst.SetStatus(pb.InstanceStatus_INSTANCE_STATUS_FAILED)
	s.emitEvent(inst, pb.InstanceEventType_INSTANCE_EVENT_TYPE_FAILED)

	if _, autostart := inst.meta(); !autostart {
		return
	}

	attempt := inst.attempt.Load()
	delay := min(retryMinDelay<<min(attempt, 5), retryMaxDelay)
	s.log.Info("instance will be restarted", "id", inst.ID, "in", delay.String())
	time.AfterFunc(delay, func() { s.retryInstance(inst, attempt+1) })
}

// retryInstance restarts a failed instance unless it was stopped or replaced in the meantime
func (s *Server) retryInstance(inst *Instance, attempt int32) {
	err := s.replaceInstance(inst.ID, inst, attempt, nil, false)
	if err != nil && !errors.Is(err, errInstanceReplaced) && !errors.Is(err, errNotRunning) {
		s.log.Warn("instance restart failed", "id", inst.ID, "error", err)
		inst.attempt.Store(attempt)
		s.failInstance(inst, err)
	}
}

var (
	errInstanceReplaced = errors.New("instance was replaced")  // the instance was replaced while waiting
	errNotRunning       = errors.New("service is not running") // the service is shutting down
)

// replaceInstance rebuilds and starts an instance under the same ID unless it was stopped
func (s *Server) replaceInstance(id string, expect *Instance, attempt int32, mutate func(*instanceSpec), revive bool) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	return s.replaceLocked(id, expect, attempt, mutate, revive)
}

// currentInstance returns the instance registered under an ID, nil when there is none
func (s *Server) currentInstance(id string) *Instance {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.instances[id]
}

// replaceLocked is replaceInstance for a caller that holds opMu
func (s *Server) replaceLocked(id string, expect *Instance, attempt int32, mutate func(*instanceSpec), revive bool) error {
	if !s.running.Load() {
		return errNotRunning
	}

	s.mu.RLock()
	old, ok := s.instances[id]
	s.mu.RUnlock()
	if !ok && expect != nil {
		return errInstanceReplaced
	}
	if !ok {
		return fmt.Errorf("instance %q not found", id)
	}
	if expect != nil && (old != expect || old.Stopped()) {
		return errInstanceReplaced
	}

	wasStopped := old.GetStatus() == pb.InstanceStatus_INSTANCE_STATUS_STOPPED && !revive
	sp := old.spec()
	if mutate != nil {
		mutate(&sp)
	}

	inst, err := s.buildInstance(sp)
	if err != nil {
		return err
	}

	// Stop the old engine first so its listeners and ports are free again
	_ = old.Stop()
	if old.server != nil {
		inst.seedUsage(old.usageSnapshot())
	}

	inst.attempt.Store(attempt)
	if expect != nil {
		// A retry keeps showing why it failed until it connects
		inst.setFailure(old.failure())
	}

	s.mu.Lock()
	s.instances[id] = inst
	s.mu.Unlock()

	if wasStopped {
		_ = inst.Stop()
		inst.SetStatus(pb.InstanceStatus_INSTANCE_STATUS_STOPPED)
	} else {
		inst.SetStatus(pb.InstanceStatus_INSTANCE_STATUS_STARTING)
	}

	var persistErr error
	if s.persistDir != "" {
		persistErr = s.savePersisted(inst)
	}

	s.emitEvent(inst, pb.InstanceEventType_INSTANCE_EVENT_TYPE_UPDATED)
	if !wasStopped {
		go s.runInstance(inst)
	}

	if persistErr != nil {
		return fmt.Errorf("applied but failed to persist: %w", persistErr)
	}
	return nil
}

// awaitStart waits for a new server instance to finish its first start.
// A server that failed to come up is removed again and the reason returned.
func (s *Server) awaitStart(id string) error {
	s.mu.RLock()
	inst, ok := s.instances[id]
	s.mu.RUnlock()
	if !ok {
		return nil
	}

	select {
	case <-inst.settled:
	case <-time.After(serverStartWait):
	}

	if inst.GetStatus() != pb.InstanceStatus_INSTANCE_STATUS_FAILED {
		return nil
	}

	reason := inst.failure()
	if _, err := s.stopInstance(id, false); err != nil {
		s.log.Warn("failed to remove an instance that did not start", "id", id, "error", err)
	}
	return fmt.Errorf("server failed to start: %s", reason)
}

// restartInstance restarts an instance from its stored config, also reviving a stopped one
func (s *Server) restartInstance(id string) error {
	return s.replaceInstance(id, nil, 0, nil, true)
}

// updateInstance applies an UpdateInstanceRequest
func (s *Server) updateInstance(req *pb.UpdateInstanceRequest) (err error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	inst := s.currentInstance(req.InstanceId)
	if inst == nil {
		return fmt.Errorf("instance %q not found", req.InstanceId)
	}

	platformChanged := req.PlatformId != nil || req.ForcePlatform != nil || req.Retries != nil || req.ResetRetries
	follow := req.SubscriptionOption != nil || req.SubscriptionOptionName != nil
	if inst.server != nil {
		switch {
		case len(req.ListenAddrs) > 0 || req.ResetListenAddrs:
			return errors.New("listen addresses can only be set on client instances")
		case platformChanged:
			return errors.New("platform settings can only be set on client instances")
		case req.GroupId != nil:
			return errors.New("only client instances can join a group")
		case follow:
			return errors.New("only client instances can follow a subscription")
		}
	} else if req.ProviderUuid != nil {
		return errors.New("a provider can only be set on server instances")
	}

	if req.Retries != nil && !req.ResetRetries {
		if err := config.ValidateRetries(int(*req.Retries)); err != nil {
			return err
		}
	}

	if req.Name != nil && strings.TrimSpace(*req.Name) == "" {
		return errors.New("name cannot be empty")
	}

	if req.Config != nil && subscription.IsURL([]byte(*req.Config)) {
		return errors.New("a subscription URL cannot replace a config, start a client from it instead")
	}

	if follow && (req.Config != nil || req.GroupId != nil) {
		return errors.New("subscription_option cannot be combined with config or group_id")
	}

	if req.GroupId != nil {
		g, err := s.getGroup(*req.GroupId)
		if err != nil {
			return err
		}
		if g.src != nil {
			return errors.New("a subscription group takes instances by being started into it")
		}
	}

	// An instance follows its subscription only while it runs the config and group it was given
	leaves := inst.getLink() != nil && (req.Config != nil || req.GroupId != nil)
	if leaves && req.GroupId == nil {
		return errors.New("an instance of a subscription group cannot take another config without moving to a plain group, set group_id")
	}

	var opt subscription.Option
	var idx int
	if follow {
		if opt, idx, err = s.followTarget(inst, req); err != nil {
			return err
		}
	}

	mutate := func(sp *instanceSpec) {
		if req.Name != nil {
			sp.name = resolveInstanceName(*req.Name)
		}
		if req.Autostart != nil {
			sp.autostart = *req.Autostart
		}
		if req.Config != nil {
			sp.config = *req.Config
		}
		if follow {
			sp.config = opt.URL
		}
		if req.ResetListenAddrs {
			sp.listenAddrs = nil
		} else if len(req.ListenAddrs) > 0 {
			sp.listenAddrs = req.ListenAddrs
		}
		if req.ServerId != nil {
			sp.serverID = strings.TrimSpace(*req.ServerId)
			if sp.server {
				sp.serverID = resolveServerID(sp.serverID)
			}
		}
		if req.ProviderUuid != nil {
			sp.providerUUID = strings.TrimSpace(*req.ProviderUuid)
		}
		if req.PlatformId != nil {
			sp.platformID = strings.TrimSpace(*req.PlatformId)
		}
		if req.ForcePlatform != nil {
			sp.forcePlatform = *req.ForcePlatform
		}
		if req.ResetRetries {
			sp.retries = nil
		} else if req.Retries != nil {
			sp.retries = retriesPtr(req.Retries)
		}
		if leaves {
			sp.link = nil
		}
		if req.GroupId != nil {
			sp.groupID = *req.GroupId
		}
	}

	oldGroup := inst.group()
	newGroup := oldGroup
	if req.GroupId != nil {
		newGroup = *req.GroupId
	}
	defer func() {
		if err == nil && newGroup != oldGroup {
			s.emitGroupUpdated(oldGroup)
			s.emitGroupUpdated(newGroup)
		}
	}()

	var rollback func()
	if follow {
		link := inst.getLink()
		oldName, oldIdx := link.target()
		oldURL := link.swapURL(opt.URL)
		link.follow(idx, opt)
		rollback = func() {
			link.follow(oldIdx, subscription.Option{Name: oldName})
			link.swapURL(oldURL)
		}
	}

	if req.Config != nil || len(req.ListenAddrs) > 0 || req.ResetListenAddrs || platformChanged || req.ServerId != nil || req.ProviderUuid != nil {
		// A connected client takes the change in place, anything else is rebuilt so it applies at once
		var applied bool
		var err error
		if inst.client != nil && inst.client.IsRunning() && inst.GetStatus() == pb.InstanceStatus_INSTANCE_STATUS_STARTED {
			sp := inst.spec()
			mutate(&sp)
			applied, err = s.retargetLocked(inst, sp)
		}
		if !applied && err == nil {
			// No expected instance: that guard is for the restart retry, a user edit must also apply to a stopped one
			err = s.replaceLocked(inst.ID, nil, inst.attempt.Load(), mutate, false)
		}
		if err != nil && !applied && rollback != nil && s.currentInstance(inst.ID) == inst {
			rollback()
		}
		return err
	}

	if follow {
		if err := s.applyConfigLocked(inst.ID, opt.URL); err != nil {
			rollback()
			return fmt.Errorf("apply the connection: %w", err)
		}
	}

	cur := s.currentInstance(inst.ID)
	if cur == nil {
		return fmt.Errorf("instance %q not found", req.InstanceId)
	}

	sp := cur.spec()
	mutate(&sp)
	cur.setMeta(sp.name, sp.autostart)
	cur.setGroup(sp.groupID)
	if leaves {
		cur.clearLink()
	}

	var persistErr error
	if s.persistDir != "" {
		persistErr = s.savePersisted(cur)
	}

	s.emitEvent(cur, pb.InstanceEventType_INSTANCE_EVENT_TYPE_UPDATED)
	if persistErr != nil {
		return fmt.Errorf("applied but failed to persist: %w", persistErr)
	}
	return nil
}

// emitEvent broadcasts an InstanceEvent of the given type for an instance
func (s *Server) emitEvent(inst *Instance, event pb.InstanceEventType) {
	s.emit(inst, event, false)
}

// emit broadcasts an instance event carrying the instance as it is now
func (s *Server) emit(inst *Instance, event pb.InstanceEventType, removed bool) {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()

	info := inst.Info()
	s.broadcastEvent(&pb.InstanceEvent{
		InstanceId:   inst.ID,
		Name:         info.Name,
		InstanceType: info.Type,
		EventType:    event,
		Info:         info,
		Removed:      removed,
	})
}

// stopInstance stops an instance, removing it unless keep is set.
// A removed server instance hands back the usage nobody has collected yet.
func (s *Server) stopInstance(id string, keep bool) (map[string]engine.Usage, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.Lock()
	inst, ok := s.instances[id]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("instance %q not found", id)
	}

	if !keep {
		delete(s.instances, id)
	}
	s.mu.Unlock()

	err := inst.Stop()
	inst.SetStatus(pb.InstanceStatus_INSTANCE_STATUS_STOPPED)

	var leftover map[string]engine.Usage
	if inst.server != nil && !keep {
		leftover, _ = inst.usageSnapshot()
	}

	if s.persistDir != "" {
		switch {
		case !keep:
			s.deletePersisted(id)
		default:
			if perr := s.savePersisted(inst); perr != nil {
				err = errors.Join(err, fmt.Errorf("persist instance: %w", perr))
			}
		}

		if inst.server != nil {
			if keep {
				s.saveUsage(inst)
			} else {
				s.deleteUsage(id)
			}
		}
	}

	s.emit(inst, pb.InstanceEventType_INSTANCE_EVENT_TYPE_STOPPED, !keep)
	if !keep {
		s.emitGroupUpdated(inst.group())
	}
	return leftover, err
}

// broadcastEvent sends an InstanceEvent to all connected service clients
func (s *Server) broadcastEvent(event *pb.InstanceEvent) {
	for _, c := range s.relay.broadcast.snapshot() {
		c.sendInstanceEvent(event)
	}
}

// listInstances returns info for all managed instances
func (s *Server) listInstances() []*pb.InstanceInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	infos := make([]*pb.InstanceInfo, 0, len(s.instances))
	for _, inst := range s.instances {
		infos = append(infos, inst.Info())
	}
	return infos
}

// getInstance returns the full details for a single instance
func (s *Server) getInstance(id string) *pb.GetInstanceResponse {
	s.mu.RLock()
	inst, ok := s.instances[id]
	s.mu.RUnlock()
	if !ok {
		return &pb.GetInstanceResponse{Error: fmt.Sprintf("instance %q not found", id)}
	}

	sp := inst.spec()
	return &pb.GetInstanceResponse{
		Info:               inst.Info(),
		Config:             sp.config,
		ListenAddrs:        sp.listenAddrs,
		GroupId:            sp.groupID,
		SubscriptionOption: int32(sp.link.index()),
		PlatformId:         sp.platformID,
		ForcePlatform:      sp.forcePlatform,
		Retries:            retriesInt32(sp.retries),
		ServerId:           sp.serverID,
		ProviderUuid:       sp.providerUUID,
	}
}

// clientConfigUpdated stores a config the server updated for a running client
func (s *Server) clientConfigUpdated(inst *Instance, gen uint64, raw string) {
	if !inst.setServerConfig(gen, raw) || inst.Stopped() || s.currentInstance(inst.ID) != inst {
		return
	}
	s.instanceSaved(inst)
}

// savePersisted writes an instance record to the persist directory
func (s *Server) savePersisted(inst *Instance) error {
	sp := inst.spec()
	rec := persistRecord{
		ID:            inst.ID,
		Name:          sp.name,
		Autostart:     sp.autostart,
		Config:        sp.config,
		ListenAddrs:   sp.listenAddrs,
		ProviderUUID:  sp.providerUUID,
		ServerID:      sp.serverID,
		PlatformID:    sp.platformID,
		ForcePlatform: sp.forcePlatform,
		Retries:       sp.retries,
		GroupID:       sp.groupID,
		Link:          sp.link.persisted(),
		Type:          "client",
		Stopped:       inst.GetStatus() == pb.InstanceStatus_INSTANCE_STATUS_STOPPED,
	}
	if inst.server != nil {
		rec.Type = "server"
	}

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal record: %w", err)
	}

	return common.WriteFileAtomic(filepath.Join(s.persistDir, inst.ID+".json"), data, persistFileMode)
}

// deletePersisted removes a persisted instance record from disk
func (s *Server) deletePersisted(id string) {
	path := filepath.Join(s.persistDir, id+".json")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		s.log.Warn("persist: failed to remove record", "path", path, "error", err)
	}
}

// saveFlags writes the flags changed from their default so they survive a restart
func (s *Server) saveFlags() error {
	if s.persistDir == "" {
		return nil
	}

	values := map[string]string{}
	for _, f := range flags.List() {
		if !f.Locked && f.Value != f.Default {
			values[f.Key] = f.Value
		}
	}

	data, err := json.MarshalIndent(values, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal flags: %w", err)
	}

	return common.WriteFileAtomic(filepath.Join(s.persistDir, flagsDir, "flags.json"), data, persistFileMode)
}

// loadFlags restores the flags saved by an earlier run, leaving the ones the environment or -f already changed alone
func (s *Server) loadFlags() {
	data, err := os.ReadFile(filepath.Join(s.persistDir, flagsDir, "flags.json"))
	if err != nil {
		if !os.IsNotExist(err) {
			s.log.Warn("persist: failed to read flags", "error", err)
		}
		return
	}

	var values map[string]string
	if err := json.Unmarshal(data, &values); err != nil {
		s.log.Warn("persist: failed to parse flags", "error", err)
		return
	}

	current := map[string]flags.Flag{}
	for _, f := range flags.List() {
		current[f.Key] = f
	}

	for key, value := range values {
		f, ok := current[key]
		if !ok || f.Locked || f.Value != f.Default {
			continue
		}
		if err := flags.Set(key, value); err != nil {
			s.log.Warn("persist: failed to restore flag", "key", key, "error", err)
		}
	}
}

// saveUsage writes the usage of a server instance that no panel has confirmed yet
func (s *Server) saveUsage(inst *Instance) {
	usage, token := inst.usageSnapshot()
	if len(usage) == 0 {
		s.deleteUsage(inst.ID)
		return
	}

	data, err := json.Marshal(persistUsageRecord{Token: token, Usage: usage})
	if err != nil {
		s.log.Warn("persist: failed to marshal usage", "id", inst.ID, "error", err)
		return
	}

	if err := common.WriteFileAtomic(filepath.Join(s.persistDir, usageDir, inst.ID+".json"), data, persistFileMode); err != nil {
		s.log.Warn("persist: failed to write usage", "id", inst.ID, "error", err)
	}
}

// loadUsage restores the unconfirmed usage of a server instance saved by an earlier run
func (s *Server) loadUsage(inst *Instance) {
	path := filepath.Join(s.persistDir, usageDir, inst.ID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			s.log.Warn("persist: failed to read usage", "path", path, "error", err)
		}
		return
	}

	var rec persistUsageRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		s.log.Warn("persist: failed to parse usage", "path", path, "error", err)
		return
	}

	inst.seedUsage(rec.Usage, rec.Token)
}

// deleteUsage removes the persisted usage of an instance
func (s *Server) deleteUsage(id string) {
	path := filepath.Join(s.persistDir, usageDir, id+".json")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		s.log.Warn("persist: failed to remove usage", "path", path, "error", err)
	}
}

// usageLoop periodically saves the usage of running server instances until the service stops
func (s *Server) usageLoop(stop <-chan struct{}) {
	defer s.bgWG.Done()

	ticker := time.NewTicker(usageSaveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.mu.RLock()
			servers := make([]*Instance, 0, len(s.instances))
			for _, inst := range s.instances {
				if inst.server != nil {
					servers = append(servers, inst)
				}
			}
			s.mu.RUnlock()

			for _, inst := range servers {
				s.saveUsage(inst)
			}
		}
	}
}

// persistProvider saves a provider record if persistence is enabled
func (s *Server) persistProvider(mp *ManagedProvider) error {
	if s.persistDir == "" {
		return nil
	}

	if err := s.saveProvider(mp); err != nil {
		return fmt.Errorf("applied but failed to persist: %w", err)
	}
	return nil
}

// saveProvider writes a provider record with its current config to the persist directory
func (s *Server) saveProvider(mp *ManagedProvider) error {
	data, err := json.MarshalIndent(persistProviderRecord{
		UUID:   mp.UUID,
		Name:   mp.Name,
		Config: json.RawMessage(mp.CurrentConfig()),
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal provider record: %w", err)
	}

	return common.WriteFileAtomic(filepath.Join(s.persistDir, providersDir, mp.UUID+".json"), data, persistFileMode)
}

// deletePersistedProvider removes a persisted provider record from disk
func (s *Server) deletePersistedProvider(uuid string) {
	path := filepath.Join(s.persistDir, providersDir, uuid+".json")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		s.log.Warn("persist: failed to remove provider record", "path", path, "error", err)
	}
}

// loadPersistedProviders reads all provider records from the persist dir and restores them
func (s *Server) loadPersistedProviders() {
	dir := filepath.Join(s.persistDir, providersDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			s.log.Warn("persist: failed to read providers dir", "dir", dir, "error", err)
		}
		return
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			s.log.Warn("persist: failed to read provider record", "path", path, "error", err)
			continue
		}

		var rec persistProviderRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			s.log.Warn("persist: failed to parse provider record", "path", path, "error", err)
			continue
		}

		if _, err := s.addProvider(rec.UUID, rec.Name, string(rec.Config)); err != nil {
			s.log.Warn("persist: failed to restore provider", "uuid", rec.UUID, "error", err)
		} else {
			s.log.Info("persist: restored provider", "uuid", rec.UUID, "name", rec.Name)
		}
	}
}

// saveGroup writes a group record to the persist directory
func (s *Server) saveGroup(g *Group) error {
	if s.persistDir == "" {
		return nil
	}

	rec := persistGroup{ID: g.ID, Name: g.groupName(), Type: g.groupType()}
	if g.src != nil {
		rec.Subscription = g.src.persisted()
	}

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal group record: %w", err)
	}

	return common.WriteFileAtomic(filepath.Join(s.persistDir, groupsDir, g.ID+".json"), data, persistFileMode)
}

// deletePersistedGroup removes a persisted group record from disk
func (s *Server) deletePersistedGroup(id string) {
	if s.persistDir == "" {
		return
	}

	path := filepath.Join(s.persistDir, groupsDir, id+".json")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		s.log.Warn("persist: failed to remove group record", "path", path, "error", err)
	}
}

// loadPersistedGroups reads all group records from the persist dir and restores them
func (s *Server) loadPersistedGroups() {
	dir := filepath.Join(s.persistDir, groupsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !os.IsNotExist(err) {
			s.log.Warn("persist: failed to read groups dir", "dir", dir, "error", err)
		}
		return
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			s.log.Warn("persist: failed to read group record", "path", path, "error", err)
			continue
		}

		var rec persistGroup
		if err := json.Unmarshal(data, &rec); err != nil || rec.ID == "" {
			s.log.Warn("persist: failed to parse group record", "path", path, "error", err)
			continue
		}

		g := &Group{ID: rec.ID, name: rec.Name, src: restoreSource(rec.Subscription)}
		s.mu.Lock()
		s.groups[g.ID] = g
		s.mu.Unlock()
		s.log.Info("persist: restored group", "id", g.ID, "name", rec.Name)
	}
}

// loadPersistedInstances reads all records from the persist dir and restores them
func (s *Server) loadPersistedInstances() {
	entries, err := os.ReadDir(s.persistDir)
	if err != nil {
		if !os.IsNotExist(err) {
			s.log.Warn("persist: failed to read persist dir", "dir", s.persistDir, "error", err)
		}
		return
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		path := filepath.Join(s.persistDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			s.log.Warn("persist: failed to read record", "path", path, "error", err)
			continue
		}

		var rec persistRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			s.log.Warn("persist: failed to parse record", "path", path, "error", err)
			continue
		}

		if rec.Type != "server" && rec.Type != "client" {
			s.log.Warn("persist: unknown instance type in record", "path", path, "type", rec.Type)
			continue
		}

		switch {
		case !rec.Autostart || rec.Stopped:
			err = s.loadStopped(rec)
		case rec.Type == "server":
			_, err = s.startServer(&pb.StartServerRequest{
				Config:       rec.Config,
				InstanceId:   rec.ID,
				Name:         rec.Name,
				Autostart:    rec.Autostart,
				ProviderUuid: rec.ProviderUUID,
				ServerId:     rec.ServerID,
			}, rec.ProviderUUID)
		default:
			_, err = s.addClient(&pb.AddClientRequest{
				Config:        rec.Config,
				ListenAddrs:   rec.ListenAddrs,
				InstanceId:    rec.ID,
				Name:          rec.Name,
				Autostart:     rec.Autostart,
				ServerId:      rec.ServerID,
				PlatformId:    rec.PlatformID,
				ForcePlatform: rec.ForcePlatform,
				Retries:       retriesInt32(rec.Retries),
			}, &restoredMember{groupID: rec.GroupID, link: restoreLink(rec.Link)}, true)
		}

		if err != nil {
			s.log.Error("persist: failed to restore instance, its record stays on disk and is tried again on the next start", "id", rec.ID, "path", path, "error", err)
		} else {
			s.log.Info("persist: restored instance", "id", rec.ID, "name", rec.Name, "type", rec.Type)
		}
	}
}

// loadStopped registers a persisted instance in the stopped state so it can be restarted later
func (s *Server) loadStopped(rec persistRecord) error {
	id, err := resolveInstanceID(rec.ID)
	if err != nil {
		return err
	}

	name := resolveInstanceName(rec.Name)
	if rec.Type != "server" {
		name = resolveClientName(rec.Name, rec.Config)
	}

	sp := instanceSpec{
		id:            id,
		name:          name,
		config:        rec.Config,
		autostart:     rec.Autostart,
		providerUUID:  rec.ProviderUUID,
		listenAddrs:   rec.ListenAddrs,
		serverID:      rec.ServerID,
		platformID:    rec.PlatformID,
		forcePlatform: rec.ForcePlatform,
		retries:       rec.Retries,
		server:        rec.Type == "server",
	}
	if !sp.server {
		sp.groupID = s.restoredGroupID(rec.GroupID, id)
		if g, err := s.getGroup(sp.groupID); err == nil && g.src != nil {
			sp.link = restoreLink(rec.Link)
		}
	}

	inst, err := s.buildInstance(sp)
	if err != nil {
		return err
	}

	if inst.server != nil {
		s.loadUsage(inst)
	}

	return s.addInstance(inst, false)
}

// maxInFlight is how many requests of one connection may run alongside each other
const maxInFlight = 128

// clientConn handles a single service client connection
type clientConn struct {
	svc      *Server           // owning service
	raw      net.Conn          // connection as accepted, used to force it closed
	nc       net.Conn          // client connection, encrypted after the handshake
	remote   net.Addr          // client address
	role     role              // access level of the client
	writeCh  chan *pb.Response // responses waiting to be written
	closing  chan struct{}     // closed when the read side ends, the writer flushes and exits
	done     chan struct{}     // closed when the writer exits
	inflight chan struct{}     // limits concurrent requests

	cancelMu sync.Mutex                    // guards cancels
	cancels  map[uint64]context.CancelFunc // cancels running requests by request ID
}

// newClientConn allocates a clientConn for an incoming connection
func newClientConn(svc *Server, nc net.Conn) *clientConn {
	return &clientConn{
		svc:      svc,
		raw:      nc,
		nc:       nc,
		remote:   nc.RemoteAddr(),
		writeCh:  make(chan *pb.Response, 256),
		closing:  make(chan struct{}),
		done:     make(chan struct{}),
		inflight: make(chan struct{}, maxInFlight),
		cancels:  make(map[uint64]context.CancelFunc),
	}
}

// serve performs the handshake, subscribes to logs, then runs the IO loops
func (c *clientConn) serve() {
	defer c.nc.Close()

	c.svc.log.Debug("client initiating handshake", "remote", c.remote)

	wrapped, pubKey, role, err := serverHandshake(c.nc, c.svc.keyPair, &c.svc.keys)
	if err != nil {
		c.svc.log.Warn("service handshake failed", "remote", c.remote, "error", err)
		c.svc.throttle.fail(hostOf(c.remote))
		return
	}
	c.nc = wrapped
	c.role = role
	c.svc.throttle.succeed(hostOf(c.remote))

	fingerprint := keyFingerprint(pubKey)
	c.svc.log.Info("client connected", "remote", c.remote, "key", fingerprint, "readonly", role == roleReadOnly)
	c.svc.relay.broadcast.subscribe(c)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		c.writeLoop()
	}()

	c.readLoop()

	c.svc.relay.broadcast.unsubscribe(c)
	close(c.closing)
	<-writerDone
	c.svc.log.Info("client disconnected", "remote", c.remote, "key", fingerprint)
}

// readLoop reads requests until the connection closes.
// Changes run one at a time in arrival order, reads and slow requests run alongside them.
func (c *clientConn) readLoop() {
	// Ends the requests that only serve this connection
	connCtx, disconnect := context.WithCancel(context.Background())
	defer disconnect()
	svcCtx, stop := c.svc.stopContext()

	var wg sync.WaitGroup
	ordered := make(chan *pb.Request, 64)
	orderedDone := make(chan struct{})
	go func() {
		defer close(orderedDone)
		for req := range ordered {
			c.handle(svcCtx, req)
		}
	}()
	defer func() {
		close(ordered)
		<-orderedDone
		go func() {
			wg.Wait()
			stop()
		}()
	}()

	for {
		req := &pb.Request{}
		if err := readFramed(c.nc, req); err != nil {
			return
		}

		if c.role == roleReadOnly && !isReadOnlyRequest(req) {
			c.svc.log.Warn("read-only client attempted a change", "remote", c.remote)
			c.reply(req, nil, errors.New("permission denied: this key is read-only"))
			return
		}

		// Canceling never waits behind the requests it is meant to stop
		if p, ok := req.Payload.(*pb.Request_Cancel); ok {
			c.reply(req, &pb.Response{Payload: &pb.Response_Cancel{Cancel: &pb.CancelResponse{Canceled: c.cancel(p.Cancel.TargetRequestId)}}}, nil)
			continue
		}

		if !runsAlongside(req) {
			ordered <- req
			continue
		}

		base := svcCtx
		switch req.Payload.(type) {
		case *pb.Request_Probe, *pb.Request_FetchSubscription:
			base = connCtx
		}
		ctx, cancel := context.WithCancel(base)
		c.track(req.RequestId, cancel)

		c.inflight <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() {
				c.untrack(req.RequestId)
				cancel()
				<-c.inflight
				wg.Done()
			}()
			c.handle(ctx, req)
		}()
	}
}

// runsAlongside reports whether a request may run at the same time as others
func runsAlongside(req *pb.Request) bool {
	switch p := req.Payload.(type) {
	case *pb.Request_Probe, *pb.Request_FetchSubscription, *pb.Request_AddVkAccount, *pb.Request_RefreshVkAccounts,
		*pb.Request_RefreshGroup, *pb.Request_CreateGroup, *pb.Request_CacheDns, *pb.Request_GenerateKeypair:
		return true
	case *pb.Request_UpdateGroup:
		return p.UpdateGroup.SubscriptionUrl != nil
	default:
		return isReadOnlyRequest(req)
	}
}

// track remembers how to cancel a running request
func (c *clientConn) track(id uint64, cancel context.CancelFunc) {
	if id == 0 {
		return
	}
	c.cancelMu.Lock()
	defer c.cancelMu.Unlock()
	c.cancels[id] = cancel
}

// untrack forgets a finished request
func (c *clientConn) untrack(id uint64) {
	c.cancelMu.Lock()
	defer c.cancelMu.Unlock()
	delete(c.cancels, id)
}

// cancel stops a running request and reports whether there was one
func (c *clientConn) cancel(id uint64) bool {
	c.cancelMu.Lock()
	defer c.cancelMu.Unlock()
	cancel, ok := c.cancels[id]
	if ok {
		cancel()
	}
	return ok
}

// handle dispatches one request and queues its response
func (c *clientConn) handle(ctx context.Context, req *pb.Request) {
	resp, err := c.dispatch(ctx, req)
	c.reply(req, resp, err)
}

// reply queues the response of a request, an error ending the connection
func (c *clientConn) reply(req *pb.Request, resp *pb.Response, err error) {
	if err != nil {
		resp = &pb.Response{Payload: &pb.Response_Error{Error: &pb.ErrorResponse{Message: err.Error()}}}
	}
	if resp != nil {
		resp.RequestId = req.RequestId
		c.send(resp)
	}
}

// sendProgress queues probe progress, dropping it when the client reads too slowly
func (c *clientConn) sendProgress(id uint64, progress *pb.ProbeProgress) {
	select {
	case c.writeCh <- &pb.Response{RequestId: id, Payload: &pb.Response_ProbeProgress{ProbeProgress: progress}}:
	default:
	}
}

// send enqueues a response, blocking until it is queued or the writer has exited
func (c *clientConn) send(resp *pb.Response) bool {
	select {
	case c.writeCh <- resp:
		return true
	case <-c.done:
		return false
	}
}

// writeLoop sends queued responses until the connection ends
func (c *clientConn) writeLoop() {
	defer c.nc.Close()
	defer close(c.done)

	write := func(resp *pb.Response) bool {
		if c.role == roleReadOnly {
			resp = readonlyView(resp)
		}
		return writeFramed(c.nc, resp) == nil && resp.GetError() == nil
	}

	for {
		select {
		case resp := <-c.writeCh:
			if !write(resp) {
				return
			}
		case <-c.closing:
			for {
				select {
				case resp := <-c.writeCh:
					if !write(resp) {
						return
					}
				default:
					return
				}
			}
		}
	}
}

// sendLog enqueues a log record without blocking
func (c *clientConn) sendLog(rec *pb.LogRecord) {
	select {
	case c.writeCh <- &pb.Response{Payload: &pb.Response_LogRecord{LogRecord: rec}}:
	default:
	}
}

// sendInstanceEvent queues an event, waiting briefly for space so state changes are not lost
func (c *clientConn) sendInstanceEvent(event *pb.InstanceEvent) {
	c.sendEvent(&pb.Response{Payload: &pb.Response_InstanceEvent{InstanceEvent: event}})
}

// sendEvent queues a pushed response, waiting briefly for space so state changes are not lost
func (c *clientConn) sendEvent(resp *pb.Response) {
	timer := time.NewTimer(eventSendTimeout)
	defer timer.Stop()

	select {
	case c.writeCh <- resp:
	case <-c.done:
	case <-timer.C:
		c.svc.log.Warn("disconnecting slow client", "remote", c.remote)
		_ = c.raw.Close()
	}
}

// dispatch handles an incoming request and returns its response, nil when it is sent later
func (c *clientConn) dispatch(ctx context.Context, req *pb.Request) (*pb.Response, error) {
	if !c.svc.running.Load() {
		return nil, errors.New("service is stopping")
	}

	switch p := req.Payload.(type) {
	case *pb.Request_StartServer:
		id, err := c.svc.startServer(p.StartServer, p.StartServer.ProviderUuid)
		answer := func(err error) *pb.Response {
			resp := &pb.StartServerResponse{InstanceId: id}
			if err != nil {
				c.svc.log.Warn("failed to start server instance", "remote", c.remote, "error", err)
				resp.InstanceId, resp.Error = "", err.Error()
			} else {
				c.svc.log.Info("started server instance", "remote", c.remote, "id", id)
			}
			return &pb.Response{Payload: &pb.Response_StartServer{StartServer: resp}}
		}
		if err != nil {
			return answer(err), nil
		}

		// Waiting for the server to come up does not hold back later changes
		go func() { c.reply(req, answer(c.svc.awaitStart(id)), nil) }()
		return nil, nil
	case *pb.Request_AddClient:
		id, err := c.svc.addClient(p.AddClient, nil, false)
		resp := &pb.AddClientResponse{InstanceId: id}
		if err != nil {
			c.svc.log.Warn("failed to add client instance", "remote", c.remote, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("added client instance", "remote", c.remote, "id", id)
		}

		return &pb.Response{Payload: &pb.Response_AddClient{AddClient: resp}}, nil
	case *pb.Request_StartClient:
		resp := &pb.StartClientResponse{InstanceId: p.StartClient.InstanceId}
		if err := c.svc.startClient(p.StartClient.InstanceId); err != nil {
			c.svc.log.Warn("failed to start client instance", "remote", c.remote, "id", p.StartClient.InstanceId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("started client instance", "remote", c.remote, "id", p.StartClient.InstanceId)
		}

		return &pb.Response{Payload: &pb.Response_StartClient{StartClient: resp}}, nil
	case *pb.Request_StopInstance:
		resp := &pb.StopInstanceResponse{}
		usage, err := c.svc.stopInstance(p.StopInstance.InstanceId, p.StopInstance.Keep)
		if len(usage) > 0 {
			resp.Usage = make(map[string]*pb.Usage, len(usage))
			for uuid, u := range usage {
				resp.Usage[uuid] = usageToProto(u)
			}
		}
		if err != nil {
			c.svc.log.Warn("failed to stop instance", "remote", c.remote, "id", p.StopInstance.InstanceId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("stopped instance", "remote", c.remote, "id", p.StopInstance.InstanceId)
		}

		return &pb.Response{Payload: &pb.Response_StopInstance{StopInstance: resp}}, nil
	case *pb.Request_RestartInstance:
		resp := &pb.RestartInstanceResponse{}
		if err := c.svc.restartInstance(p.RestartInstance.InstanceId); err != nil {
			c.svc.log.Warn("failed to restart instance", "remote", c.remote, "id", p.RestartInstance.InstanceId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("restarted instance", "remote", c.remote, "id", p.RestartInstance.InstanceId)
		}

		return &pb.Response{Payload: &pb.Response_RestartInstance{RestartInstance: resp}}, nil
	case *pb.Request_UpdateInstance:
		resp := &pb.UpdateInstanceResponse{}
		if err := c.svc.updateInstance(p.UpdateInstance); err != nil {
			c.svc.log.Warn("failed to update instance", "remote", c.remote, "id", p.UpdateInstance.InstanceId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("updated instance", "remote", c.remote, "id", p.UpdateInstance.InstanceId)
		}

		return &pb.Response{Payload: &pb.Response_UpdateInstance{UpdateInstance: resp}}, nil
	case *pb.Request_UpdateProvider:
		resp := &pb.UpdateProviderResponse{}
		if err := c.svc.updateProvider(p.UpdateProvider); err != nil {
			c.svc.log.Warn("failed to update provider", "remote", c.remote, "uuid", p.UpdateProvider.Uuid, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("updated provider", "remote", c.remote, "uuid", p.UpdateProvider.Uuid)
		}

		return &pb.Response{Payload: &pb.Response_UpdateProvider{UpdateProvider: resp}}, nil
	case *pb.Request_ListFlags:
		c.svc.log.Debug("listed flags", "remote", c.remote)
		return &pb.Response{Payload: &pb.Response_ListFlags{ListFlags: &pb.ListFlagsResponse{Flags: listFlagsInfo()}}}, nil
	case *pb.Request_SetFlag:
		resp := &pb.SetFlagResponse{}
		if err := flags.Set(p.SetFlag.Key, p.SetFlag.Value); err != nil {
			c.svc.log.Warn("failed to set flag", "remote", c.remote, "key", p.SetFlag.Key, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("set flag", "remote", c.remote, "key", p.SetFlag.Key, "value", p.SetFlag.Value)
			if err := c.svc.saveFlags(); err != nil {
				c.svc.log.Warn("persist: failed to save flags", "error", err)
				resp.Error = fmt.Sprintf("applied but failed to persist: %v", err)
			}
		}

		return &pb.Response{Payload: &pb.Response_SetFlag{SetFlag: resp}}, nil
	case *pb.Request_AddVkAccount:
		resp := &pb.AddVkAccountResponse{}
		ctx, cancel := context.WithTimeout(ctx, addVKAccountTimeout)
		acct, err := vk.AddAccountFromCookie(ctx, p.AddVkAccount.Cookie)
		cancel()
		if err != nil {
			c.svc.log.Warn("failed to add vk account", "remote", c.remote, "error", err)
			resp.Error = err.Error()
		} else {
			resp.AccountId = acct.ID
			resp.Name = acct.Name
			c.svc.log.Info("added vk account", "remote", c.remote, "account", acct.ID, "name", acct.Name)
		}

		return &pb.Response{Payload: &pb.Response_AddVkAccount{AddVkAccount: resp}}, nil
	case *pb.Request_FetchSubscription:
		resp := &pb.FetchSubscriptionResponse{}
		ctx, cancel := context.WithTimeout(ctx, subscriptionRequestTimeout)
		sub, err := fetchSubscription(ctx, p.FetchSubscription.Url)
		cancel()
		if err != nil {
			c.svc.log.Warn("failed to fetch subscription", "remote", c.remote, "error", err)
			resp.Error = err.Error()
		} else {
			resp.Subscription = subscriptionInfoProto(sub.Info, sub.Options)
		}

		return &pb.Response{Payload: &pb.Response_FetchSubscription{FetchSubscription: resp}}, nil
	case *pb.Request_GetVersion:
		return &pb.Response{Payload: &pb.Response_GetVersion{GetVersion: &pb.GetVersionResponse{Version: version.String()}}}, nil
	case *pb.Request_GenerateClientConfig:
		resp := &pb.GenerateClientConfigResponse{}
		if cfg, err := c.svc.generateClientConfig(p.GenerateClientConfig); err != nil {
			c.svc.log.Warn("failed to generate client config", "remote", c.remote, "user", p.GenerateClientConfig.UserUuid, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("generated client config", "remote", c.remote, "user", p.GenerateClientConfig.UserUuid)
			resp.Config = cfg
		}

		return &pb.Response{Payload: &pb.Response_GenerateClientConfig{GenerateClientConfig: resp}}, nil
	case *pb.Request_GenerateKeypair:
		resp := &pb.GenerateKeypairResponse{}
		if pub, priv, err := config.GenerateKeyPair(); err != nil {
			resp.Error = err.Error()
		} else {
			resp.PubKey, resp.PrivKey = pub, priv
		}

		return &pb.Response{Payload: &pb.Response_GenerateKeypair{GenerateKeypair: resp}}, nil
	case *pb.Request_CalculateMtu:
		resp, err := calculateMTU(p.CalculateMtu)
		if err != nil {
			resp = &pb.CalculateMtuResponse{Error: err.Error()}
		}

		return &pb.Response{Payload: &pb.Response_CalculateMtu{CalculateMtu: resp}}, nil
	case *pb.Request_CacheDns:
		resp := &pb.CacheDnsResponse{}
		if err := cacheDNS(); err != nil {
			resp.Error = err.Error()
		}

		return &pb.Response{Payload: &pb.Response_CacheDns{CacheDns: resp}}, nil
	case *pb.Request_Probe:
		resp := &pb.ProbeResponse{}
		results, err := probeServices(ctx, p.Probe, func(progress *pb.ProbeProgress) { c.sendProgress(req.RequestId, progress) })
		resp.Results = results
		if err != nil {
			resp.Error = err.Error()
		}

		return &pb.Response{Payload: &pb.Response_Probe{Probe: resp}}, nil
	case *pb.Request_DeleteVkAccount:
		resp := &pb.DeleteVkAccountResponse{}
		removed, err := vk.DeleteAccount(p.DeleteVkAccount.AccountId)
		switch {
		case err != nil:
			resp.Error = err.Error()
		case !removed:
			resp.Error = fmt.Sprintf("vk account %q not found", p.DeleteVkAccount.AccountId)
		default:
			c.svc.log.Info("deleted vk account", "remote", c.remote, "account", p.DeleteVkAccount.AccountId)
		}
		if resp.Error != "" {
			c.svc.log.Warn("failed to delete vk account", "remote", c.remote, "account", p.DeleteVkAccount.AccountId, "error", resp.Error)
		}

		return &pb.Response{Payload: &pb.Response_DeleteVkAccount{DeleteVkAccount: resp}}, nil
	case *pb.Request_RefreshVkAccounts:
		resp := &pb.RefreshVkAccountsResponse{}
		ctx, cancel := context.WithTimeout(ctx, refreshVKAccountsTimeout)
		results, err := vk.RefreshAll(ctx, p.RefreshVkAccounts.AccountIds...)
		cancel()
		if err != nil {
			c.svc.log.Warn("failed to refresh vk accounts", "remote", c.remote, "error", err)
			resp.Error = err.Error()
		} else {
			for _, r := range results {
				if r.Error != nil {
					if resp.Errors == nil {
						resp.Errors = map[string]string{}
					}
					resp.Errors[r.Account.ID] = r.Error.Error()
				}
			}
			c.svc.log.Info("refreshed vk accounts", "remote", c.remote, "accounts", len(results), "failed", len(resp.Errors))
			resp.Accounts, resp.Error = vkAccountInfos()
		}

		return &pb.Response{Payload: &pb.Response_RefreshVkAccounts{RefreshVkAccounts: resp}}, nil
	case *pb.Request_RefreshGroup:
		resp := &pb.RefreshGroupResponse{}
		g, err := c.svc.getGroup(p.RefreshGroup.GroupId)
		if err == nil {
			ctx, cancel := context.WithTimeout(ctx, subscriptionRequestTimeout)
			err = c.svc.refreshGroup(ctx, g)
			cancel()
			resp.Group = c.svc.groupProto(g)
		}
		if err != nil {
			c.svc.log.Warn("failed to refresh group", "remote", c.remote, "group", p.RefreshGroup.GroupId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("refreshed group", "remote", c.remote, "group", p.RefreshGroup.GroupId)
		}

		return &pb.Response{Payload: &pb.Response_RefreshGroup{RefreshGroup: resp}}, nil
	case *pb.Request_CreateGroup:
		resp := &pb.CreateGroupResponse{}
		ctx, cancel := context.WithTimeout(ctx, subscriptionRequestTimeout)
		g, err := c.svc.createGroup(ctx, p.CreateGroup.Name, p.CreateGroup.SubscriptionUrl, p.CreateGroup.SubscriptionAutoRefresh, p.CreateGroup.SubscriptionRefreshMinutes)
		cancel()
		if err != nil {
			c.svc.log.Warn("failed to create group", "remote", c.remote, "error", err)
			resp.Error = err.Error()
		} else {
			resp.Group = c.svc.groupProto(g)
			c.svc.log.Info("created group", "remote", c.remote, "group", g.ID)
		}

		return &pb.Response{Payload: &pb.Response_CreateGroup{CreateGroup: resp}}, nil
	case *pb.Request_ListGroups:
		return &pb.Response{Payload: &pb.Response_ListGroups{ListGroups: &pb.ListGroupsResponse{Groups: c.svc.listGroups()}}}, nil
	case *pb.Request_UpdateGroup:
		resp := &pb.UpdateGroupResponse{}
		ctx, cancel := context.WithTimeout(ctx, subscriptionRequestTimeout)
		err := c.svc.updateGroup(ctx, p.UpdateGroup)
		cancel()
		if err != nil {
			c.svc.log.Warn("failed to update group", "remote", c.remote, "group", p.UpdateGroup.GroupId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("updated group", "remote", c.remote, "group", p.UpdateGroup.GroupId)
		}

		return &pb.Response{Payload: &pb.Response_UpdateGroup{UpdateGroup: resp}}, nil
	case *pb.Request_DeleteGroup:
		resp := &pb.DeleteGroupResponse{}
		if err := c.svc.deleteGroup(p.DeleteGroup.GroupId, p.DeleteGroup.DeleteInstances); err != nil {
			c.svc.log.Warn("failed to delete group", "remote", c.remote, "group", p.DeleteGroup.GroupId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("deleted group", "remote", c.remote, "group", p.DeleteGroup.GroupId)
		}

		return &pb.Response{Payload: &pb.Response_DeleteGroup{DeleteGroup: resp}}, nil
	case *pb.Request_ListVkAccounts:
		resp := &pb.ListVkAccountsResponse{}
		resp.Accounts, resp.Error = vkAccountInfos()
		return &pb.Response{Payload: &pb.Response_ListVkAccounts{ListVkAccounts: resp}}, nil
	case *pb.Request_ReorderVkAccounts:
		resp := &pb.ReorderVkAccountsResponse{}
		if err := vk.ReorderAccounts(p.ReorderVkAccounts.AccountIds); err != nil {
			c.svc.log.Warn("failed to reorder vk accounts", "remote", c.remote, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("reordered vk accounts", "remote", c.remote)
			resp.Accounts, resp.Error = vkAccountInfos()
		}

		return &pb.Response{Payload: &pb.Response_ReorderVkAccounts{ReorderVkAccounts: resp}}, nil
	case *pb.Request_ListInstances:
		c.svc.log.Debug("listed instances", "remote", c.remote)
		return &pb.Response{Payload: &pb.Response_ListInstances{ListInstances: &pb.ListInstancesResponse{
			Instances: c.svc.listInstances(),
		}}}, nil
	case *pb.Request_GetInstance:
		resp := c.svc.getInstance(p.GetInstance.InstanceId)
		if resp.Error != "" {
			c.svc.log.Warn("get instance failed", "remote", c.remote, "id", p.GetInstance.InstanceId, "error", resp.Error)
		} else {
			c.svc.log.Debug("fetched instance", "remote", c.remote, "id", p.GetInstance.InstanceId)
		}

		return &pb.Response{Payload: &pb.Response_GetInstance{GetInstance: resp}}, nil
	case *pb.Request_ValidateServerConfig:
		c.svc.log.Debug("validated server config", "remote", c.remote)
		return &pb.Response{Payload: &pb.Response_ValidateServerConfig{
			ValidateServerConfig: handleValidateServerConfig(p.ValidateServerConfig),
		}}, nil
	case *pb.Request_ValidateClientConfig:
		c.svc.log.Debug("validated client config", "remote", c.remote)
		return &pb.Response{Payload: &pb.Response_ValidateClientConfig{
			ValidateClientConfig: handleValidateClientConfig(p.ValidateClientConfig),
		}}, nil
	case *pb.Request_ConvertClientConfig:
		resp, err := handleConvertClientConfig(p.ConvertClientConfig)
		if err != nil {
			c.svc.log.Warn("failed to convert client config", "remote", c.remote, "error", err)
			resp = &pb.ConvertClientConfigResponse{Error: err.Error()}
		} else {
			c.svc.log.Debug("converted client config", "remote", c.remote)
		}

		return &pb.Response{Payload: &pb.Response_ConvertClientConfig{ConvertClientConfig: resp}}, nil
	case *pb.Request_AddProvider:
		resp := &pb.AddProviderResponse{}
		uuid, err := c.svc.addProvider(p.AddProvider.Uuid, p.AddProvider.Name, p.AddProvider.Config)
		if err != nil {
			c.svc.log.Warn("failed to add provider", "remote", c.remote, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("added provider", "remote", c.remote, "uuid", uuid)
			resp.Uuid = uuid
		}

		return &pb.Response{Payload: &pb.Response_AddProvider{AddProvider: resp}}, nil
	case *pb.Request_GetProvider:
		resp := c.svc.getProvider(p.GetProvider.Uuid)
		if resp.Error != "" {
			c.svc.log.Warn("get provider failed", "remote", c.remote, "uuid", p.GetProvider.Uuid, "error", resp.Error)
		} else {
			c.svc.log.Debug("fetched provider", "remote", c.remote, "uuid", p.GetProvider.Uuid)
		}

		return &pb.Response{Payload: &pb.Response_GetProvider{GetProvider: resp}}, nil
	case *pb.Request_ListProviders:
		c.svc.log.Debug("listed providers", "remote", c.remote)
		return &pb.Response{Payload: &pb.Response_ListProviders{ListProviders: &pb.ListProvidersResponse{
			Providers: c.svc.listProviders(),
		}}}, nil
	case *pb.Request_DeleteProvider:
		resp := &pb.DeleteProviderResponse{}
		if err := c.svc.deleteProvider(p.DeleteProvider.Uuid); err != nil {
			c.svc.log.Warn("failed to delete provider", "remote", c.remote, "uuid", p.DeleteProvider.Uuid, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("deleted provider", "remote", c.remote, "uuid", p.DeleteProvider.Uuid)
		}

		return &pb.Response{Payload: &pb.Response_DeleteProvider{DeleteProvider: resp}}, nil
	case *pb.Request_ValidateProviderConfig:
		c.svc.log.Debug("validated provider config", "remote", c.remote)
		return &pb.Response{Payload: &pb.Response_ValidateProviderConfig{
			ValidateProviderConfig: handleValidateProviderConfig(p.ValidateProviderConfig),
		}}, nil
	case *pb.Request_AddProviderRoute:
		resp := &pb.AddProviderRouteResponse{}
		if err := c.svc.addProviderRoute(p.AddProviderRoute.ProviderUuid, p.AddProviderRoute.Route); err != nil {
			c.svc.log.Warn("failed to add provider route", "remote", c.remote, "provider", p.AddProviderRoute.ProviderUuid, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("added provider route", "remote", c.remote, "provider", p.AddProviderRoute.ProviderUuid, "route", p.AddProviderRoute.Route.GetId())
		}
		return &pb.Response{Payload: &pb.Response_AddProviderRoute{AddProviderRoute: resp}}, nil
	case *pb.Request_DeleteProviderRoute:
		resp := &pb.DeleteProviderRouteResponse{}
		if err := c.svc.deleteProviderRoute(p.DeleteProviderRoute.ProviderUuid, p.DeleteProviderRoute.RouteId); err != nil {
			c.svc.log.Warn("failed to delete provider route", "remote", c.remote, "provider", p.DeleteProviderRoute.ProviderUuid, "route", p.DeleteProviderRoute.RouteId, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("deleted provider route", "remote", c.remote, "provider", p.DeleteProviderRoute.ProviderUuid, "route", p.DeleteProviderRoute.RouteId)
		}
		return &pb.Response{Payload: &pb.Response_DeleteProviderRoute{DeleteProviderRoute: resp}}, nil
	case *pb.Request_ListProviderRoutes:
		resp := c.svc.listProviderRoutes(p.ListProviderRoutes.ProviderUuid)
		if resp.Error != "" {
			c.svc.log.Warn("failed to list provider routes", "remote", c.remote, "provider", p.ListProviderRoutes.ProviderUuid, "error", resp.Error)
		} else {
			c.svc.log.Debug("listed provider routes", "remote", c.remote, "provider", p.ListProviderRoutes.ProviderUuid)
		}
		return &pb.Response{Payload: &pb.Response_ListProviderRoutes{ListProviderRoutes: resp}}, nil
	case *pb.Request_AddProviderUser:
		resp := &pb.AddProviderUserResponse{}
		if err := c.svc.addProviderUser(p.AddProviderUser.ProviderUuid, p.AddProviderUser.User); err != nil {
			c.svc.log.Warn("failed to add provider user", "remote", c.remote, "provider", p.AddProviderUser.ProviderUuid, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("added provider user", "remote", c.remote, "provider", p.AddProviderUser.ProviderUuid, "user", p.AddProviderUser.User.GetUuid())
		}
		return &pb.Response{Payload: &pb.Response_AddProviderUser{AddProviderUser: resp}}, nil
	case *pb.Request_DeleteProviderUser:
		resp := &pb.DeleteProviderUserResponse{}
		if err := c.svc.deleteProviderUser(p.DeleteProviderUser.ProviderUuid, p.DeleteProviderUser.UserUuid); err != nil {
			c.svc.log.Warn("failed to delete provider user", "remote", c.remote, "provider", p.DeleteProviderUser.ProviderUuid, "user", p.DeleteProviderUser.UserUuid, "error", err)
			resp.Error = err.Error()
		} else {
			c.svc.log.Info("deleted provider user", "remote", c.remote, "provider", p.DeleteProviderUser.ProviderUuid, "user", p.DeleteProviderUser.UserUuid)
		}
		return &pb.Response{Payload: &pb.Response_DeleteProviderUser{DeleteProviderUser: resp}}, nil
	case *pb.Request_ListProviderUsers:
		resp := c.svc.listProviderUsers(p.ListProviderUsers.ProviderUuid)
		if resp.Error != "" {
			c.svc.log.Warn("failed to list provider users", "remote", c.remote, "provider", p.ListProviderUsers.ProviderUuid, "error", resp.Error)
		} else {
			c.svc.log.Debug("listed provider users", "remote", c.remote, "provider", p.ListProviderUsers.ProviderUuid)
		}
		return &pb.Response{Payload: &pb.Response_ListProviderUsers{ListProviderUsers: resp}}, nil
	case *pb.Request_GetStats:
		resp := c.svc.getStats(p.GetStats)
		if resp.Error != "" {
			c.svc.log.Warn("failed to get stats", "remote", c.remote, "id", p.GetStats.InstanceId, "error", resp.Error)
		} else {
			c.svc.log.Debug("fetched stats", "remote", c.remote, "id", p.GetStats.InstanceId, "collect", p.GetStats.Collect)
		}
		return &pb.Response{Payload: &pb.Response_GetStats{GetStats: resp}}, nil
	case *pb.Request_ListSessions:
		resp := c.svc.listSessions(p.ListSessions.InstanceId)
		if resp.Error != "" {
			c.svc.log.Warn("failed to list sessions", "remote", c.remote, "id", p.ListSessions.InstanceId, "error", resp.Error)
		} else {
			c.svc.log.Debug("listed sessions", "remote", c.remote, "id", p.ListSessions.InstanceId)
		}
		return &pb.Response{Payload: &pb.Response_ListSessions{ListSessions: resp}}, nil
	case *pb.Request_Kick:
		resp := c.svc.kick(p.Kick)
		if resp.Error != "" {
			c.svc.log.Warn("failed to kick", "remote", c.remote, "id", p.Kick.InstanceId, "error", resp.Error)
		} else {
			c.svc.log.Info("kicked", "remote", c.remote, "id", p.Kick.InstanceId, "user", p.Kick.UserUuid, "session", p.Kick.SessionId, "tunnels", resp.Kicked)
		}
		return &pb.Response{Payload: &pb.Response_Kick{Kick: resp}}, nil
	default:
		return nil, fmt.Errorf("unknown request type")
	}
}

// addProvider creates and registers a new managed provider with the specified UUID
func (s *Server) addProvider(id, name string, providerData string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = uuid.New().String()
	} else if err := validateID(id); err != nil {
		return "", fmt.Errorf("invalid provider uuid: %w", err)
	}

	// Loading the provider may take a while, so it happens outside the lock
	prov, err := newProvider(providerData)
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.providers[id]; exists {
		_ = prov.Stop()
		return "", fmt.Errorf("provider with UUID %q already exists", id)
	}

	mp := &ManagedProvider{
		UUID:     id,
		Name:     resolveInstanceName(name),
		Provider: prov,
		Config:   providerData,
	}
	s.providers[id] = mp

	if s.persistDir != "" {
		if err := s.saveProvider(mp); err != nil {
			delete(s.providers, id)
			_ = prov.Stop()
			return "", fmt.Errorf("persist provider: %w", err)
		}
	}

	s.log.Info("added provider", "uuid", id, "name", mp.Name, "type", prov.ID())
	return id, nil
}

// listProviders returns info for all registered providers with their usage status
func (s *Server) listProviders() []*pb.ProviderInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	infos := make([]*pb.ProviderInfo, 0, len(s.providers))
	for _, mp := range s.providers {
		inUse := false
		for _, inst := range s.instances {
			if inst.ProviderUUID == mp.UUID {
				inUse = true
				break
			}
		}
		infos = append(infos, &pb.ProviderInfo{
			Uuid:  mp.UUID,
			Name:  mp.Name,
			InUse: inUse,
		})
	}
	return infos
}

// getProvider returns the full details for a single provider with usage status
func (s *Server) getProvider(uuid string) *pb.GetProviderResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()

	mp, ok := s.providers[uuid]
	if !ok {
		return &pb.GetProviderResponse{Error: fmt.Sprintf("provider %q not found", uuid)}
	}

	inUse := false
	for _, inst := range s.instances {
		if inst.ProviderUUID == uuid {
			inUse = true
			break
		}
	}

	return &pb.GetProviderResponse{
		Provider: &pb.ProviderInfo{
			Uuid:   mp.UUID,
			Name:   mp.Name,
			Config: mp.CurrentConfig(),
			InUse:  inUse,
		},
	}
}

// deleteProvider removes a provider - fails if any instance is using it
func (s *Server) deleteProvider(uuid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.providers[uuid]; !ok {
		return fmt.Errorf("provider %q not found", uuid)
	}

	for _, inst := range s.instances {
		if inst.ProviderUUID == uuid {
			return fmt.Errorf("cannot delete provider %q: instance %q is using it", uuid, inst.ID)
		}
	}

	mp := s.providers[uuid]
	delete(s.providers, uuid)

	if s.persistDir != "" {
		s.deletePersistedProvider(uuid)
	}

	if err := mp.Provider.Stop(); err != nil {
		s.log.Warn("failed to stop provider during deletion", "uuid", uuid, "error", err)
	}

	s.log.Info("deleted provider", "uuid", uuid, "name", mp.Name)
	return nil
}

// updateProvider renames a provider or reloads it with a new config
func (s *Server) updateProvider(req *pb.UpdateProviderRequest) error {
	s.mu.RLock()
	mp, ok := s.providers[req.Uuid]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("provider %q not found", req.Uuid)
	}

	if req.Name != nil && strings.TrimSpace(*req.Name) == "" {
		return errors.New("name cannot be empty")
	}

	if req.Config != nil {
		check, err := newProvider(*req.Config)
		if err != nil {
			return err
		}

		_ = check.Stop()
		if check.ID() != mp.Provider.ID() {
			return fmt.Errorf("provider type cannot change from %q to %q", mp.Provider.ID(), check.ID())
		}

		if err := s.validateProviderUsers(mp.UUID, check); err != nil {
			return err
		}

		before := s.grants(mp)
		err = mp.Provider.Update([]byte(*req.Config))
		s.kickLostAccess(mp, before)
		if err != nil {
			return fmt.Errorf("failed to reload provider: %w", err)
		}
	}

	s.mu.Lock()
	if req.Name != nil {
		mp.Name = strings.TrimSpace(*req.Name)
	}
	if req.Config != nil {
		mp.Config = *req.Config
	}
	s.mu.Unlock()

	return s.persistProvider(mp)
}

// addProviderRoute adds a route to a provider
func (s *Server) addProviderRoute(providerUUID string, route *pb.RouteInfo) error {
	s.mu.RLock()
	mp, ok := s.providers[providerUUID]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("provider %q not found", providerUUID)
	}
	if route == nil {
		return errors.New("route is required")
	}

	r := routeFromInfo(route)
	if err := r.Validate(); err != nil {
		return err
	}

	before := s.grants(mp)
	err := mp.Provider.AddRoute(r)
	s.kickLostAccess(mp, before)
	if err != nil {
		return err
	}

	return s.persistProvider(mp)
}

// deleteProviderRoute removes a route from a provider
func (s *Server) deleteProviderRoute(providerUUID string, routeID string) error {
	s.mu.RLock()
	mp, ok := s.providers[providerUUID]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("provider %q not found", providerUUID)
	}

	before := s.grants(mp)
	if err := mp.Provider.DeleteRoute(routeID); err != nil {
		s.kickLostAccess(mp, before)
		return err
	}

	var errs []error
	for _, user := range mp.Provider.GetAllUsers() {
		if cleaned, changed := withoutRoute(user, routeID); changed {
			errs = append(errs, mp.Provider.AddUser(&cleaned))
		}
	}

	s.kickLostAccess(mp, before)
	return errors.Join(append(errs, s.persistProvider(mp))...)
}

// listProviderRoutes returns all routes from a provider
func (s *Server) listProviderRoutes(providerUUID string) *pb.ListProviderRoutesResponse {
	s.mu.RLock()
	mp, ok := s.providers[providerUUID]
	s.mu.RUnlock()
	if !ok {
		return &pb.ListProviderRoutesResponse{Error: fmt.Sprintf("provider %q not found", providerUUID)}
	}

	routes := mp.Provider.GetAllRoutes()
	pbRoutes := make([]*pb.RouteInfo, 0, len(routes))
	for _, r := range routes {
		pbRoutes = append(pbRoutes, routeToInfo(r))
	}

	return &pb.ListProviderRoutesResponse{Routes: pbRoutes}
}

// addProviderUser adds a user to a provider
func (s *Server) addProviderUser(providerUUID string, user *pb.UserInfo) error {
	s.mu.RLock()
	mp, ok := s.providers[providerUUID]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("provider %q not found", providerUUID)
	}
	if user == nil {
		return errors.New("user is required")
	}

	u := userFromInfo(user)
	if err := s.validateProviderUser(mp, *u); err != nil {
		return err
	}

	before := s.grants(mp)
	err := mp.Provider.AddUser(u)
	s.kickLostAccess(mp, before)
	if err != nil {
		return err
	}

	return s.persistProvider(mp)
}

// deleteProviderUser removes a user from a provider
func (s *Server) deleteProviderUser(providerUUID string, userUUID string) error {
	s.mu.RLock()
	mp, ok := s.providers[providerUUID]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("provider %q not found", providerUUID)
	}

	before := s.grants(mp)
	err := mp.Provider.DeleteUser(userUUID)
	s.kickLostAccess(mp, before)
	if err != nil {
		return err
	}

	return s.persistProvider(mp)
}

// listProviderUsers returns all users from a provider
func (s *Server) listProviderUsers(providerUUID string) *pb.ListProviderUsersResponse {
	s.mu.RLock()
	mp, ok := s.providers[providerUUID]
	s.mu.RUnlock()
	if !ok {
		return &pb.ListProviderUsersResponse{Error: fmt.Sprintf("provider %q not found", providerUUID)}
	}

	users := mp.Provider.GetAllUsers()
	pbUsers := make([]*pb.UserInfo, 0, len(users))
	for _, u := range users {
		pbUsers = append(pbUsers, userToInfo(u))
	}

	return &pb.ListProviderUsersResponse{Users: pbUsers}
}
