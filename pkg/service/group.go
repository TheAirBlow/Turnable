package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	pb "github.com/theairblow/turnable/pkg/service/proto"
	"github.com/theairblow/turnable/pkg/subscription"
)

const (
	groupTypeSubscription = "subscription"     // Group type of a group that follows a subscription
	subDefaultRefresh     = 30 * time.Minute   // Refresh interval when none is given
	subMaxRefresh         = 7 * 24 * time.Hour // Longest refresh interval accepted
	subCheckInterval      = 30 * time.Second   // How often groups are checked for a due refresh
)

// Group is a named set of client instances, a subscription group also follows a subscription
type Group struct {
	ID string // Unique group ID

	mu   sync.Mutex          // Guards name
	name string              // Display name
	src  *subscriptionSource // Subscription the group follows, nil for a plain group
}

// groupName returns the display name
func (g *Group) groupName() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.name
}

// groupType returns the group type, empty for a plain group
func (g *Group) groupType() string {
	if g.src != nil {
		return groupTypeSubscription
	}
	return ""
}

// persistGroup is the on-disk form of a group
type persistGroup struct {
	ID           string         `json:"id"`                     // Group ID
	Name         string         `json:"name"`                   // Display name
	Type         string         `json:"type,omitempty"`         // Group type
	Subscription *persistSource `json:"subscription,omitempty"` // Subscription the group follows
}

// subscriptionSource is the subscription a group follows
type subscriptionSource struct {
	refreshMu sync.Mutex // Serializes refreshes

	mu       sync.Mutex            // Guards everything below
	url      string                // Subscription URL
	options  []subscription.Option // Connections the subscription offers
	info     subscription.Info     // Metadata from the last successful fetch
	auto     bool                  // Refresh periodically
	interval time.Duration         // Time between refreshes
	next     time.Time             // When the next refresh is due, zero when auto is off
	err      string                // Why the last refresh failed
}

// persistSource is the on-disk form of subscriptionSource
type persistSource struct {
	URL            string                `json:"url"`                       // Subscription URL
	Options        []subscription.Option `json:"options"`                   // Connections the subscription offers
	AutoRefresh    bool                  `json:"auto_refresh"`              // Refresh periodically
	RefreshMinutes int                   `json:"refresh_minutes,omitempty"` // Minutes between refreshes
	Info           subscription.Info     `json:"info"`                      // Metadata from the last successful fetch
	Error          string                `json:"error,omitempty"`           // Why the last refresh failed
}

// subscriptionLink binds an instance to one connection of its group's subscription
type subscriptionLink struct {
	mu     sync.Mutex // Guards everything below
	option int        // Index of the connection, used when its name is gone
	name   string     // Name of the connection
	url    string     // turnable:// URL the subscription last offered for it
}

// persistLink is the on-disk form of subscriptionLink
type persistLink struct {
	Option int    `json:"option,omitempty"` // Index of the connection
	Name   string `json:"name,omitempty"`   // Name of the connection
	URL    string `json:"url"`              // turnable:// URL last offered for it
}

// newLink follows option idx
func newLink(idx int, opt subscription.Option) *subscriptionLink {
	return &subscriptionLink{option: idx, name: opt.Name, url: opt.URL}
}

// restoreLink rebuilds the link of a persisted instance
func restoreLink(p *persistLink) *subscriptionLink {
	if p == nil {
		return nil
	}
	return &subscriptionLink{option: p.Option, name: p.Name, url: p.URL}
}

// persisted returns the on-disk form, nil for no link
func (l *subscriptionLink) persisted() *persistLink {
	if l == nil {
		return nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	return &persistLink{Option: l.option, Name: l.name, URL: l.url}
}

// target returns the connection being followed
func (l *subscriptionLink) target() (name string, index int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.name, l.option
}

// follow moves the link to option idx and reports whether its URL differs from the last one and whether the connection moved
func (l *subscriptionLink) follow(idx int, opt subscription.Option) (changed, moved bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	moved = l.option != idx || l.name != opt.Name
	l.option, l.name = idx, opt.Name
	return opt.URL != l.url, moved
}

// swapURL replaces the last offered URL and returns the old one
func (l *subscriptionLink) swapURL(url string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	old := l.url
	l.url = url
	return old
}

// index returns the index of the followed connection
func (l *subscriptionLink) index() int {
	if l == nil {
		return 0
	}

	_, idx := l.target()
	return idx
}

// refreshInterval converts the optional minutes of a request, defaulting to subDefaultRefresh
func refreshInterval(minutes *int32) (time.Duration, error) {
	if minutes == nil || *minutes == 0 {
		return subDefaultRefresh, nil
	}

	d := time.Duration(*minutes) * time.Minute
	if d < time.Minute || d > subMaxRefresh {
		return 0, fmt.Errorf("subscription refresh must be between 1 minute and %d minutes", int(subMaxRefresh/time.Minute))
	}
	return d, nil
}

// newSource starts following a freshly fetched subscription
func newSource(sub *subscription.Subscription, auto *bool, minutes *int32) (*subscriptionSource, error) {
	interval, err := refreshInterval(minutes)
	if err != nil {
		return nil, err
	}

	src := &subscriptionSource{
		url:      sub.URL,
		options:  sub.Options,
		info:     sub.Info,
		auto:     auto == nil || *auto,
		interval: interval,
	}
	src.schedule()
	return src, nil
}

// restoreSource rebuilds the source of a persisted group
func restoreSource(p *persistSource) *subscriptionSource {
	if p == nil {
		return nil
	}

	interval := time.Duration(p.RefreshMinutes) * time.Minute
	if interval < time.Minute {
		interval = subDefaultRefresh
	}

	src := &subscriptionSource{
		url:      p.URL,
		options:  p.Options,
		info:     p.Info,
		auto:     p.AutoRefresh,
		interval: interval,
		err:      p.Error,
	}
	src.schedule()
	return src
}

// schedule sets the next refresh, the lock must be held or the source not shared yet
func (src *subscriptionSource) schedule() {
	if src.auto {
		src.next = time.Now().Add(src.interval)
	} else {
		src.next = time.Time{}
	}
}

// due reports whether an automatic refresh is overdue
func (src *subscriptionSource) due(now time.Time) bool {
	if src == nil {
		return false
	}

	src.mu.Lock()
	defer src.mu.Unlock()
	return src.auto && !now.Before(src.next)
}

// option returns the connection at idx
func (src *subscriptionSource) option(idx int) (subscription.Option, error) {
	src.mu.Lock()
	defer src.mu.Unlock()
	if idx < 0 || idx >= len(src.options) {
		return subscription.Option{}, fmt.Errorf("subscription has %d connections, option %d does not exist", len(src.options), idx)
	}
	return src.options[idx], nil
}

// configure changes the refresh settings
func (src *subscriptionSource) configure(auto *bool, minutes *int32) error {
	var interval time.Duration
	if minutes != nil {
		var err error
		if interval, err = refreshInterval(minutes); err != nil {
			return err
		}
	}

	src.mu.Lock()
	defer src.mu.Unlock()
	if auto != nil {
		src.auto = *auto
	}
	if interval > 0 {
		src.interval = interval
	}
	src.schedule()
	return nil
}

// record stores a successful fetch
func (src *subscriptionSource) record(sub *subscription.Subscription) {
	src.mu.Lock()
	defer src.mu.Unlock()
	src.info = sub.Info
	src.options = sub.Options
	src.err = ""
	src.schedule()
}

// fail stores why a refresh failed and schedules the next try
func (src *subscriptionSource) fail(err error) {
	src.mu.Lock()
	defer src.mu.Unlock()
	src.err = err.Error()
	src.schedule()
}

// persisted returns the on-disk form
func (src *subscriptionSource) persisted() *persistSource {
	src.mu.Lock()
	defer src.mu.Unlock()
	return &persistSource{
		URL:            src.url,
		Options:        src.options,
		AutoRefresh:    src.auto,
		RefreshMinutes: int(src.interval / time.Minute),
		Info:           src.info,
		Error:          src.err,
	}
}

// proto returns the protobuf form
func (src *subscriptionSource) proto() *pb.SubscriptionInfo {
	src.mu.Lock()
	defer src.mu.Unlock()

	names := make([]string, len(src.options))
	for i, opt := range src.options {
		names[i] = opt.Name
	}

	info := subscriptionInfoProto(src.info, names)
	info.AutoRefresh = src.auto
	info.RefreshMinutes = int32(src.interval / time.Minute)
	if !src.next.IsZero() {
		info.NextRefresh = src.next.Unix()
	}
	info.Error = src.err
	return info
}

// subscriptionInfoProto converts fetched subscription metadata and connection names
func subscriptionInfoProto(info subscription.Info, names []string) *pb.SubscriptionInfo {
	out := &pb.SubscriptionInfo{
		Url:                 info.URL,
		Title:               info.Title,
		Announce:            info.Announce,
		SupportUrl:          info.SupportURL,
		WebPageUrl:          info.WebPageURL,
		Filename:            info.Filename,
		Upload:              info.Upload,
		Download:            info.Download,
		Total:               info.Total,
		Expire:              info.Expire,
		UpdateIntervalHours: int32(info.UpdateInterval / time.Hour),
		Routing:             info.Routing,
		Headers:             info.Headers,
	}
	if !info.FetchedAt.IsZero() {
		out.FetchedAt = info.FetchedAt.Unix()
	}
	for _, name := range names {
		out.Options = append(out.Options, &pb.SubscriptionOption{Name: name})
	}
	return out
}

// optionNames lists the names of a subscription's connections
func optionNames(sub *subscription.Subscription) []string {
	names := make([]string, len(sub.Options))
	for i, opt := range sub.Options {
		names[i] = opt.Name
	}
	return names
}

// fetchSubscription downloads a subscription in service mode
func fetchSubscription(ctx context.Context, url string) (*subscription.Subscription, error) {
	return subscription.Fetch(ctx, url, subscription.ModeService)
}

var (
	errNotSubscription = errors.New("group does not follow a subscription")
	errGroupNotFound   = errors.New("group not found")
)

// getGroup returns a group by ID
func (s *Server) getGroup(id string) (*Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[id]
	if !ok {
		return nil, fmt.Errorf("%w: %q", errGroupNotFound, id)
	}
	return g, nil
}

// groupMembers returns the instances of a group
func (s *Server) groupMembers(id string) []*Instance {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var members []*Instance
	for _, inst := range s.instances {
		if inst.group() == id {
			members = append(members, inst)
		}
	}
	slices.SortFunc(members, func(a, b *Instance) int { return strings.Compare(a.ID, b.ID) })
	return members
}

// groupProto returns the protobuf form of a group
func (s *Server) groupProto(g *Group) *pb.GroupInfo {
	info := &pb.GroupInfo{Id: g.ID, Name: g.groupName(), Type: g.groupType()}
	for _, inst := range s.groupMembers(g.ID) {
		info.InstanceIds = append(info.InstanceIds, inst.ID)
	}
	if g.src != nil {
		info.Subscription = g.src.proto()
	}
	return info
}

// listGroups returns every group by name
func (s *Server) listGroups() []*pb.GroupInfo {
	s.mu.RLock()
	groups := make([]*Group, 0, len(s.groups))
	for _, g := range s.groups {
		groups = append(groups, g)
	}
	s.mu.RUnlock()

	slices.SortFunc(groups, func(a, b *Group) int {
		return strings.Compare(a.groupName()+"\x00"+a.ID, b.groupName()+"\x00"+b.ID)
	})

	out := make([]*pb.GroupInfo, len(groups))
	for i, g := range groups {
		out[i] = s.groupProto(g)
	}
	return out
}

// emitGroupEvent broadcasts a group change to every connected service client
func (s *Server) emitGroupEvent(g *Group, event pb.GroupEventType) {
	s.broadcast(&pb.Response{Payload: &pb.Response_GroupEvent{GroupEvent: &pb.GroupEvent{EventType: event, Group: s.groupProto(g)}}})
}

// broadcast sends a pushed response to every connected service client
func (s *Server) broadcast(resp *pb.Response) {
	for _, c := range s.relay.broadcast.snapshot() {
		c.sendEvent(resp)
	}
}

// emitGroupUpdated tells clients that the group with this ID changed, a group that is gone is skipped
func (s *Server) emitGroupUpdated(id string) {
	if id == "" {
		return
	}

	if g, err := s.getGroup(id); err == nil {
		s.emitGroupEvent(g, pb.GroupEventType_GROUP_EVENT_TYPE_UPDATED)
	}
}

// createGroup creates a plain group, or a subscription group when a subscription URL is given
func (s *Server) createGroup(ctx context.Context, name, subURL string, auto *bool, minutes *int32) (*Group, error) {
	g := &Group{ID: uuid.NewString(), name: strings.TrimSpace(name)}

	if subURL = strings.TrimSpace(subURL); subURL != "" {
		if !subscription.IsURL([]byte(subURL)) {
			return nil, errors.New("subscription_url must be an http or https URL")
		}
		if _, err := refreshInterval(minutes); err != nil {
			return nil, err
		}

		sub, err := fetchSubscription(ctx, subURL)
		if err != nil {
			return nil, err
		}
		if g.src, err = newSource(sub, auto, minutes); err != nil {
			return nil, err
		}
		if g.name == "" {
			g.name = sub.Title
		}
	}

	if g.name == "" {
		g.name = "Group"
	}

	s.mu.Lock()
	s.groups[g.ID] = g
	s.mu.Unlock()

	if err := s.saveGroup(g); err != nil {
		s.mu.Lock()
		delete(s.groups, g.ID)
		s.mu.Unlock()
		return nil, fmt.Errorf("persist group: %w", err)
	}

	s.emitGroupEvent(g, pb.GroupEventType_GROUP_EVENT_TYPE_CREATED)
	return g, nil
}

// updateGroup applies an UpdateGroupRequest
func (s *Server) updateGroup(req *pb.UpdateGroupRequest) error {
	g, err := s.getGroup(req.GroupId)
	if err != nil {
		return err
	}

	if req.Name != nil && strings.TrimSpace(*req.Name) == "" {
		return errors.New("name cannot be empty")
	}
	if g.src == nil && (req.SubscriptionAutoRefresh != nil || req.SubscriptionRefreshMinutes != nil) {
		return errNotSubscription
	}
	if g.src != nil {
		if err := g.src.configure(req.SubscriptionAutoRefresh, req.SubscriptionRefreshMinutes); err != nil {
			return err
		}
	}
	if req.Name != nil {
		g.mu.Lock()
		g.name = strings.TrimSpace(*req.Name)
		g.mu.Unlock()
	}

	err = s.saveGroup(g)
	s.emitGroupEvent(g, pb.GroupEventType_GROUP_EVENT_TYPE_UPDATED)
	return err
}

// deleteGroup removes a group, its instances leave it or are removed with it
func (s *Server) deleteGroup(id string, deleteInstances bool) error {
	g, err := s.getGroup(id)
	if err != nil {
		return err
	}

	members := s.groupMembers(id)
	info := s.groupProto(g)

	s.mu.Lock()
	delete(s.groups, id)
	s.mu.Unlock()
	s.deletePersistedGroup(id)

	var errs []error
	for _, inst := range members {
		if deleteInstances {
			if err := s.stopInstance(inst.ID, false); err != nil {
				errs = append(errs, err)
			}
			continue
		}

		inst.leaveGroup()
		s.instanceSaved(inst)
	}

	s.broadcast(&pb.Response{Payload: &pb.Response_GroupEvent{GroupEvent: &pb.GroupEvent{EventType: pb.GroupEventType_GROUP_EVENT_TYPE_DELETED, Group: info}}})
	return errors.Join(errs...)
}

// subscriptionLoop refreshes the subscription groups when they fall due, until the service stops
func (s *Server) subscriptionLoop(stop <-chan struct{}) {
	defer s.bgWG.Done()

	ticker := time.NewTicker(subCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			s.mu.RLock()
			var due []*Group
			for _, g := range s.groups {
				if g.src.due(now) {
					due = append(due, g)
				}
			}
			s.mu.RUnlock()

			for _, g := range due {
				ctx, cancel := context.WithCancel(context.Background())
				go func() {
					select {
					case <-stop:
						cancel()
					case <-ctx.Done():
					}
				}()

				if err := s.refreshGroup(ctx, g); err != nil {
					s.log.Warn("subscription refresh failed", "group", g.ID, "error", err)
				}
				cancel()
			}
		}
	}
}

// refreshGroup fetches a group's subscription and moves each instance onto its connection's current link
func (s *Server) refreshGroup(ctx context.Context, g *Group) error {
	src := g.src
	if src == nil {
		return errNotSubscription
	}

	src.refreshMu.Lock()
	defer src.refreshMu.Unlock()

	src.mu.Lock()
	url := src.url
	src.mu.Unlock()

	sub, err := fetchSubscription(ctx, url)
	if err != nil {
		src.fail(err)
		s.groupSaved(g)
		return err
	}

	src.record(sub)

	var errs []error
	for _, inst := range s.groupMembers(g.ID) {
		if err := s.followSubscription(inst, sub); err != nil {
			errs = append(errs, fmt.Errorf("instance %s: %w", inst.ID, err))
		}
	}

	err = errors.Join(errs...)
	if err != nil {
		src.fail(err)
	}
	s.groupSaved(g)
	return err
}

// followSubscription moves an instance onto the current link of its connection
func (s *Server) followSubscription(inst *Instance, sub *subscription.Subscription) error {
	link := inst.link
	if link == nil {
		return nil
	}

	name, index := link.target()
	opt, idx, ok := sub.Find(name, index)
	if !ok {
		return fmt.Errorf("the subscription no longer offers the connection %q", name)
	}
	changed, moved := link.follow(idx, opt)
	if !changed {
		if moved && s.persistDir != "" {
			s.mu.RLock()
			current := s.instances[inst.ID] == inst
			s.mu.RUnlock()
			if current {
				if err := s.savePersisted(inst); err != nil {
					s.log.Warn("persist: failed to save instance", "id", inst.ID, "error", err)
				}
			}
		}
		return nil
	}

	old := link.swapURL(opt.URL)
	if err := s.applyConfig(inst, opt.URL); err != nil {
		link.swapURL(old)
		return fmt.Errorf("apply the new connection: %w", err)
	}

	s.log.Info("subscription connection changed, instance updated", "id", inst.ID)
	return nil
}

// applyConfig makes an instance run a new config, keeping a running client connected until it drops
func (s *Server) applyConfig(inst *Instance, raw string) error {
	if !inst.Stopped() && inst.client != nil && inst.client.IsRunning() {
		target, next, err := buildClientTarget(raw, inst.serverID, inst.platformID, inst.forcePlatform, inst.retries, func(raw string) { s.clientConfigUpdated(inst, raw) })
		if err != nil {
			return err
		}

		s.opMu.Lock()
		defer s.opMu.Unlock()
		inst.client.Retarget(target, next)
		inst.setRawConfig(raw)
		s.instanceSaved(inst)
		return nil
	}

	if !inst.Stopped() {
		err := s.replaceInstance(inst.ID, inst, inst.attempt.Load(), func(sp *instanceSpec) { sp.config = raw }, false)
		if errors.Is(err, errInstanceReplaced) {
			return nil
		}
		return err
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()
	inst.setRawConfig(raw)
	s.instanceSaved(inst)
	return nil
}

// instanceSaved persists an instance after its group state changed and tells clients
func (s *Server) instanceSaved(inst *Instance) {
	s.mu.RLock()
	current := s.instances[inst.ID] == inst
	s.mu.RUnlock()
	if !current {
		return
	}

	if s.persistDir != "" {
		if err := s.savePersisted(inst); err != nil {
			s.log.Warn("persist: failed to save instance", "id", inst.ID, "error", err)
		}
	}
	s.emitEvent(inst, pb.InstanceEventType_INSTANCE_EVENT_TYPE_UPDATED)
}

// groupSaved persists a group and tells clients it changed
func (s *Server) groupSaved(g *Group) {
	if err := s.saveGroup(g); err != nil {
		s.log.Warn("persist: failed to save group", "group", g.ID, "error", err)
	}
	s.emitGroupEvent(g, pb.GroupEventType_GROUP_EVENT_TYPE_UPDATED)
}
