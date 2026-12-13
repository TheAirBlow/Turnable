package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/engine"
	"github.com/theairblow/turnable/pkg/flags"
	pb "github.com/theairblow/turnable/pkg/service/proto"
)

// Instance represents a managed Turnable server or client instance
type Instance struct {
	ID            string                 // Unique instance ID
	ProviderUUID  string                 // UUID of the provider this instance uses, servers only
	metaMu        sync.RWMutex           // Guards the settings below, which a client changes while it runs
	name          string                 // Display name
	autostart     bool                   // Auto-start on service boot, also retries failed starts
	config        string                 // Raw config JSON, guarded by metaMu
	listenAddrs   []string               // Listen addresses, clients only
	serverID      string                 // Server ID in access rules, or the server a client connects to
	platformID    string                 // Platform spec: comma separated IDs tried in order, "@" for the rest by priority (clients only)
	forcePlatform bool                   // Stay on platformID when its retries run out, clients only
	retries       *int                   // Overrides fallback.retries when set, clients only
	groupID       string                 // Group the instance belongs to, empty for none, guarded by metaMu
	link          *subscriptionLink      // Connection of its group's subscription the client follows, nil when it has none, guarded by metaMu
	server        *engine.TurnableServer // Server instance, nil for clients
	client        *engine.TurnableClient // Client instance, nil for servers
	status        atomic.Int32           // Current status
	provider      providers.Provider     // Provider instance, servers only
	lifeMu        sync.Mutex             // Serializes start and stop
	stopped       bool                   // Whether Stop was called
	unsubscribe   func()                 // Stops the session event feed, servers only
	attempt       atomic.Int32           // Failed starts in a row, drives the retry backoff
	lastErr       string                 // Why it last failed or lost its connection, empty while it works, guarded by metaMu
	cfgGen        uint64                 // Counts config replacements, so updates for a replaced config are dropped, guarded by metaMu
	settled       chan struct{}          // Closed once the first start attempt has finished
	settleOnce    sync.Once              // Closes settled

	usageMu sync.Mutex              // Guards unacked and token
	unacked map[string]engine.Usage // Collected usage the panel has not confirmed, servers only
	token   uint64                  // Token of the latest collected batch
}

// instanceSpec holds everything needed to build an instance
type instanceSpec struct {
	id            string            // Instance ID
	name          string            // Display name
	config        string            // Raw config
	autostart     bool              // Start with the service
	providerUUID  string            // Provider UUID, servers only
	listenAddrs   []string          // Listen addresses, clients only
	serverID      string            // Server ID in access rules, or the server a client connects to
	platformID    string            // Platform spec: comma separated IDs tried in order, "@" for the rest by priority, clients only
	forcePlatform bool              // Never switch away from platformID once its retries run out, clients only
	retries       *int              // Overrides every platform's fallback.retries, nil to leave it alone, clients only
	groupID       string            // Group the instance belongs to, empty for none
	link          *subscriptionLink // Connection of its group's subscription the client follows, nil when it has none
	server        bool              // Whether this is a server instance
}

// meta returns the display name and autostart flag
func (i *Instance) meta() (string, bool) {
	i.metaMu.RLock()
	defer i.metaMu.RUnlock()
	return i.name, i.autostart
}

// setMeta changes the display name and autostart flag
func (i *Instance) setMeta(name string, autostart bool) {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	i.name, i.autostart = name, autostart
}

// group returns the ID of the group the instance belongs to
func (i *Instance) group() string {
	i.metaMu.RLock()
	defer i.metaMu.RUnlock()
	return i.groupID
}

// setGroup moves the instance to a group, empty for none
func (i *Instance) setGroup(id string) {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	i.groupID = id
}

// moveToPlainGroup moves the instance to a plain group, it keeps the config it runs
func (i *Instance) moveToPlainGroup(id string) {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	i.groupID, i.link = id, nil
}

// getLink returns the connection of its group's subscription the instance follows, nil when it has none
func (i *Instance) getLink() *subscriptionLink {
	i.metaMu.RLock()
	defer i.metaMu.RUnlock()
	return i.link
}

// clearLink stops the instance following its group's subscription
func (i *Instance) clearLink() {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	i.link = nil
}

// failure returns why the instance last failed or lost its connection
func (i *Instance) failure() string {
	i.metaMu.RLock()
	defer i.metaMu.RUnlock()
	return i.lastErr
}

// setFailure records why the instance failed or lost its connection, empty clears it
func (i *Instance) setFailure(msg string) {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	i.lastErr = msg
}

// settle marks the first start attempt as finished
func (i *Instance) settle() {
	i.settleOnce.Do(func() { close(i.settled) })
}

// rawConfig returns the raw config
func (i *Instance) rawConfig() string {
	i.metaMu.RLock()
	defer i.metaMu.RUnlock()
	return i.config
}

// setRawConfig replaces the raw config
func (i *Instance) setRawConfig(raw string) {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	i.config = raw
}

// generation returns how many times the client config was replaced
func (i *Instance) generation() uint64 {
	i.metaMu.RLock()
	defer i.metaMu.RUnlock()
	return i.cfgGen
}

// setServerConfig stores a config the server updated, unless it was replaced since generation gen
func (i *Instance) setServerConfig(gen uint64, raw string) bool {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	if i.cfgGen != gen {
		return false
	}
	i.config = raw
	return true
}

// apply stores the settings of sp, replaced marking a new connection config
func (i *Instance) apply(sp instanceSpec, replaced bool) {
	i.metaMu.Lock()
	defer i.metaMu.Unlock()
	i.name, i.autostart, i.groupID, i.link = sp.name, sp.autostart, sp.groupID, sp.link
	i.listenAddrs, i.serverID, i.platformID = sp.listenAddrs, sp.serverID, sp.platformID
	i.forcePlatform, i.retries = sp.forcePlatform, sp.retries
	if replaced {
		i.config = sp.config
		i.cfgGen++
	}
}

// spec returns the parameters of this instance
func (i *Instance) spec() instanceSpec {
	i.metaMu.RLock()
	defer i.metaMu.RUnlock()
	return instanceSpec{
		id:            i.ID,
		name:          i.name,
		config:        i.config,
		autostart:     i.autostart,
		providerUUID:  i.ProviderUUID,
		listenAddrs:   i.listenAddrs,
		serverID:      i.serverID,
		platformID:    i.platformID,
		forcePlatform: i.forcePlatform,
		retries:       i.retries,
		groupID:       i.groupID,
		link:          i.link,
		server:        i.server != nil,
	}
}

// collectUsage returns unconfirmed usage with its token, a nil ack keeping nothing
func (i *Instance) collectUsage(ack *uint64) (map[string]engine.Usage, uint64) {
	i.usageMu.Lock()
	defer i.usageMu.Unlock()

	if ack != nil && *ack == i.token {
		i.unacked = nil
	}

	pending := i.unacked
	if pending == nil {
		pending = map[string]engine.Usage{}
	}

	for uuid, d := range i.server.CollectUsage() {
		cur := pending[uuid]
		pending[uuid] = engine.Usage{Up: cur.Up + d.Up, Down: cur.Down + d.Down}
	}

	i.token++
	if ack == nil {
		i.unacked = nil
		return pending, i.token
	}

	i.unacked = pending
	out := make(map[string]engine.Usage, len(pending))
	for uuid, d := range pending {
		out[uuid] = d
	}
	return out, i.token
}

// usageSnapshot returns all usage nobody has confirmed yet without touching the counters
func (i *Instance) usageSnapshot() (map[string]engine.Usage, uint64) {
	i.usageMu.Lock()
	defer i.usageMu.Unlock()

	out := make(map[string]engine.Usage, len(i.unacked))
	for uuid, d := range i.unacked {
		out[uuid] = d
	}

	for uuid, d := range i.server.PendingUsage() {
		cur := out[uuid]
		out[uuid] = engine.Usage{Up: cur.Up + d.Up, Down: cur.Down + d.Down}
	}

	return out, i.token
}

// seedUsage restores unconfirmed usage carried over from an earlier run of this instance
func (i *Instance) seedUsage(usage map[string]engine.Usage, token uint64) {
	i.usageMu.Lock()
	defer i.usageMu.Unlock()
	i.unacked = usage
	i.token = token
}

// errInstanceStopped is returned when an instance is started after being stopped
var errInstanceStopped = errors.New("instance was stopped")

// Start starts the underlying server or client unless the instance was already stopped
func (i *Instance) Start() error {
	i.lifeMu.Lock()
	defer i.lifeMu.Unlock()

	if i.stopped {
		return errInstanceStopped
	}

	if i.server != nil {
		return i.server.Start()
	}

	return i.client.Start(i.listenAddrs)
}

// Stopped returns whether the instance was stopped
func (i *Instance) Stopped() bool {
	i.lifeMu.Lock()
	defer i.lifeMu.Unlock()
	return i.stopped
}

// Type returns the protobuf type of this instance
func (i *Instance) Type() pb.InstanceType {
	if i.server != nil {
		return pb.InstanceType_INSTANCE_TYPE_SERVER
	}
	return pb.InstanceType_INSTANCE_TYPE_CLIENT
}

// Stop stops the instance
func (i *Instance) Stop() error {
	i.lifeMu.Lock()
	defer i.lifeMu.Unlock()

	if i.stopped {
		return nil
	}
	i.stopped = true

	if i.unsubscribe != nil {
		i.unsubscribe()
	}

	if i.server != nil && i.server.IsRunning() {
		return i.server.Stop()
	}

	if i.client != nil && i.client.IsRunning() {
		return i.client.Stop()
	}

	return nil
}

// Info returns a protobuf description of this instance
func (i *Instance) Info() *pb.InstanceInfo {
	sp := i.spec()
	info := &pb.InstanceInfo{
		Id:        i.ID,
		Name:      sp.name,
		Status:    pb.InstanceStatus(i.status.Load()),
		Autostart: sp.autostart,
		Type:      i.Type(),
		GroupId:   sp.groupID,
		Error:     i.failure(),
	}

	if i.client == nil {
		return info
	}

	if t := i.client.ActiveTarget(); t != nil {
		info.ActiveServerId, info.ActivePlatformId = t.ServerID, t.EntryID
	}

	info.Client = &pb.ClientDetails{
		ListenAddrs:        sp.listenAddrs,
		ServerId:           sp.serverID,
		PlatformId:         sp.platformID,
		ForcePlatform:      sp.forcePlatform,
		Retries:            retriesInt32(sp.retries),
		SubscriptionOption: int32(sp.link.index()),
	}
	if cfg, err := config.ParseClientConfig([]byte(sp.config)); err == nil {
		info.Client.ConfigName = cfg.Name
		info.Client.Platforms = configPlatforms(cfg)
		info.Client.Routes = configRoutes(cfg)
		for _, socket := range i.client.Sockets() {
			for _, r := range info.Client.Routes {
				if r.Id == socket.RouteID {
					r.ListenAddr = socket.Addr
				}
			}
		}
	}

	return info
}

// configRoutes lists the tunnel routes a client config offers
func configRoutes(cfg *config.ClientConfig) []*pb.ClientRouteInfo {
	var out []*pb.ClientRouteInfo
	for _, id := range cfg.RouteIDs() {
		r := cfg.Routes[id]
		out = append(out, &pb.ClientRouteInfo{Id: id, Name: r.Name, Socket: r.Socket, PortHint: int32(r.PortHint)})
	}
	return out
}

// SetStatus sets the instance status atomically
func (i *Instance) SetStatus(status pb.InstanceStatus) {
	i.status.Store(int32(status))
}

// GetStatus returns the current instance status
func (i *Instance) GetStatus() pb.InstanceStatus {
	return pb.InstanceStatus(i.status.Load())
}

// buildServerInstance returns a TurnableServer from a server config and provider
func buildServerInstance(serverID string, rawConfig string, provider providers.Provider) (*engine.TurnableServer, error) {
	cfg, err := config.ParseServerConfig([]byte(rawConfig))
	if err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate server config: %w", err)
	}

	return engine.NewTurnableServer(serverID, cfg, provider), nil
}

// buildClientTarget resolves a client config into its first target and the function picking the ones after it
func buildClientTarget(rawConfig string, serverID, platformID string, forcePlatform bool, retries *int, onUpdate func(raw string)) (*config.ClientTarget, engine.SwitchFunc, error) {
	cfg, err := config.ParseClientConfig([]byte(rawConfig))
	if err != nil {
		return nil, nil, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, nil, fmt.Errorf("validate client config: %w", err)
	}

	switcher, target, err := cfg.Switcher(serverID, platformID, forcePlatform, retries)
	if err != nil {
		return nil, nil, err
	}

	// An update keeps the form the config was given in
	asURL := strings.HasPrefix(strings.TrimSpace(rawConfig), "turnable://")
	switcher.OnChange(func(updated config.ClientConfig) {
		if asURL {
			if raw, err := updated.ToURL(); err == nil {
				onUpdate(raw)
			}
		} else if raw, err := updated.ToJSON(false); err == nil {
			onUpdate(string(raw))
		}
	})

	return target, switcher.Next, nil
}

// buildClientInstance creates a client from a config, switching platforms unless forcePlatform is set
func buildClientInstance(rawConfig string, serverID, platformID string, forcePlatform bool, retries *int, onUpdate func(raw string)) (*engine.TurnableClient, error) {
	target, next, err := buildClientTarget(rawConfig, serverID, platformID, forcePlatform, retries, onUpdate)
	if err != nil {
		return nil, err
	}

	return engine.NewSwitchingClient(target, next), nil
}

// handleValidateServerConfig validates a server config
func handleValidateServerConfig(req *pb.ValidateServerConfigRequest) *pb.ValidateServerConfigResponse {
	cfg, err := config.ParseServerConfig([]byte(req.Config))
	if err != nil {
		return &pb.ValidateServerConfigResponse{Error: err.Error()}
	}

	if err := cfg.Validate(); err != nil {
		return &pb.ValidateServerConfigResponse{Error: err.Error()}
	}

	return &pb.ValidateServerConfigResponse{Valid: true}
}

// handleValidateClientConfig validates a client config JSON or URL
func handleValidateClientConfig(req *pb.ValidateClientConfigRequest) *pb.ValidateClientConfigResponse {
	cfg, err := config.ParseClientConfig([]byte(req.Config))
	if err != nil {
		return &pb.ValidateClientConfigResponse{Error: err.Error()}
	}

	if err := cfg.Validate(); err != nil {
		return &pb.ValidateClientConfigResponse{Error: err.Error()}
	}

	return &pb.ValidateClientConfigResponse{Valid: true, ConfigName: cfg.Name, Platforms: configPlatforms(cfg), Routes: configRoutes(cfg)}
}

// handleConvertClientConfig converts a client config between JSON and URL form
func handleConvertClientConfig(req *pb.ConvertClientConfigRequest) (*pb.ConvertClientConfigResponse, error) {
	cfg, err := config.ParseClientConfig([]byte(req.Config))
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if strings.HasPrefix(strings.TrimSpace(req.Config), "turnable://") {
		out, err := cfg.ToJSON(false)
		if err != nil {
			return nil, fmt.Errorf("convert to json: %w", err)
		}

		return &pb.ConvertClientConfigResponse{Config: string(out)}, nil
	}

	out, err := cfg.ToURL()
	if err != nil {
		return nil, fmt.Errorf("convert to url: %w", err)
	}
	return &pb.ConvertClientConfigResponse{Config: out}, nil
}

// newProvider creates a provider from its config JSON and initializes it
func newProvider(rawConfig string) (providers.Provider, error) {
	var providerCfg map[string]any
	if err := json.Unmarshal([]byte(rawConfig), &providerCfg); err != nil {
		return nil, fmt.Errorf("parse provider config: %w", err)
	}

	providerType, ok := providerCfg["type"].(string)
	if !ok {
		return nil, errors.New("provider config must have a 'type' field")
	}

	handler, err := common.ProvidersHolder.GetAny(providerType)
	if err != nil {
		return nil, fmt.Errorf("failed to get provider handler for type %q: %w", providerType, err)
	}

	prov, ok := handler.(providers.Provider)
	if !ok {
		return nil, errors.New("provider handler does not implement providers.Provider interface")
	}

	if err := prov.Update([]byte(rawConfig)); err != nil {
		return nil, fmt.Errorf("failed to configure provider: %w", err)
	}

	return prov, nil
}

// handleValidateProviderConfig validates a provider config by loading it into a throwaway provider
func handleValidateProviderConfig(req *pb.ValidateProviderConfigRequest) *pb.ValidateProviderConfigResponse {
	prov, err := newProvider(req.Config)
	if err != nil {
		return &pb.ValidateProviderConfigResponse{Error: err.Error()}
	}

	_ = prov.Stop()
	return &pb.ValidateProviderConfigResponse{Valid: true}
}

// listFlagsInfo converts every registered runtime flag into its protobuf form
func listFlagsInfo() []*pb.FlagInfo {
	list := flags.List()
	out := make([]*pb.FlagInfo, len(list))
	for i, f := range list {
		out[i] = &pb.FlagInfo{
			Key:         f.Key,
			Kind:        f.Kind.String(),
			Value:       f.Value,
			Default:     f.Default,
			Locked:      f.Locked,
			Description: f.Description,
		}
	}
	return out
}

// setUnsubscribe stores the event feed's stop function, calling it if the instance already stopped
func (i *Instance) setUnsubscribe(fn func()) {
	i.lifeMu.Lock()
	defer i.lifeMu.Unlock()

	if i.stopped {
		fn()
		return
	}

	i.unsubscribe = fn
}
