package vk

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/protocol"
	http "github.com/useflyent/fhttp"

	"github.com/gorilla/websocket"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/flags"
)

const (
	vkAPIEndpoint     = "https://api.vk.ru/method"     // VK API endpoint
	vkLoginEndpoint   = "https://login.vk.ru"          // VK login endpoint
	vkCallsEndpoint   = "https://calls.okcdn.ru/fb.do" // VK calls backend endpoint
	vkClientID        = "6287487"                      // VK OAuth client ID
	vkClientSecret    = "QbYic1K3lEV5kTGiqlq2"         // VK OAuth client secret
	vkAPIVersion      = "5.275"                        // VK API version used by this client
	vkCallsAppKey     = "CGMMEJLGDIHBABABA"            // VK calls application key
	vkCallsClientVer  = "1.1"                          // VK calls client version
	vkCaptchaRetries  = 3                              // Max number of captcha retry attempts
	vkVideoTrackSlots = 36                             // Maximum video track slots reported to VK
)

// Handler manages VK authorization, signaling, and peer state
type Handler struct {
	once   sync.Once    // guards one-time setup
	mu     sync.RWMutex // protects all data fields except conn/seq/readerCancel
	connMu sync.Mutex   // protects conn, seq, readerCancel

	log        *slog.Logger          // logger, the default one when unset
	httpClient *http.Client          // HTTP client with the browser profile
	profile    common.BrowserProfile // browser fingerprint to imitate
	captchas   int                   // number of captcha challenges solved so far

	section             Section             // configured vk section
	callID              string              // call ID
	joinURL             string              // call join link
	username            string              // display name in the call
	messagesAccessToken string              // token for the messages API
	anonymToken         string              // anonymous call token
	sessionKey          string              // OK API session key
	endpoint            string              // signaling websocket endpoint
	turnInfos           []protocol.TURNInfo // TURN servers handed out for the call

	conn         *websocket.Conn    // signaling websocket
	seq          int                // next signaling sequence number
	readerCancel context.CancelFunc // stops the signaling reader

	participantsByID  map[int64]*vkParticipant // call participants by ID
	participantByPeer map[string]int64         // participant IDs by peer ID
	remoteMedia       platform.RemoteMediaInfo // remote media description
	videoTrackSlots   int                      // video track slots in use

	subscribers    map[int]chan platform.Event // event subscribers by ID
	nextSubscriber int                         // next subscriber ID
}

// SetLogger changes the slog logger instance
func (V *Handler) SetLogger(log *slog.Logger) {
	V.log = log
}

// logger returns the configured logger or the default one
func (V *Handler) logger() *slog.Logger {
	if V.log == nil {
		return slog.Default()
	}
	return V.log
}

// vkParticipant stores one call participant tracked from VK signaling
type vkParticipant struct {
	ID         int64  // Participant ID
	PeerID     string // Peer ID in the call
	ExternalID string // External user ID
	Name       string // Display name
}

// ID returns the unique ID of this handler
func (V *Handler) ID() string {
	// note: kept at vk.com for backwards compatibility
	return "vk.com"
}

// GetConfig returns the platform configuration
func (V *Handler) GetConfig() platform.Config {
	return platform.Config{
		HasInsecureAuth:     true,
		HasTURNPerIPLimits:  true, // TODO: im not sure about this
		HasInsecureTURN:     true,
		HasSharedTURNLimits: false,
		MaxTURNConnections:  10,
		BandwidthRelay:      250 * 1024,
		BandwidthP2P:        0,
	}
}

// GetTURNInfo returns the latest TURN server credentials learned from VK signaling
func (V *Handler) GetTURNInfo() []protocol.TURNInfo {
	V.ensureInit()
	V.mu.RLock()
	defer V.mu.RUnlock()
	return V.turnInfos
}

// GetPeers returns all currently known peers connected to the call
func (V *Handler) GetPeers() []platform.PeerInfo {
	V.ensureInit()
	V.mu.RLock()
	defer V.mu.RUnlock()

	ids := make([]int64, 0, len(V.participantsByID))
	for id := range V.participantsByID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	peers := make([]platform.PeerInfo, 0, len(ids))
	for _, id := range ids {
		participant := V.participantsByID[id]
		if participant == nil {
			continue
		}
		peers = append(peers, platform.PeerInfo{
			ID:         strconv.FormatInt(participant.ID, 10),
			PeerID:     participant.PeerID,
			ExternalID: participant.ExternalID,
			Name:       participant.Name,
		})
	}
	return peers
}

// GetRemoteMedia returns the latest parsed remote media description from signaling
func (V *Handler) GetRemoteMedia() platform.RemoteMediaInfo {
	V.ensureInit()
	V.mu.RLock()
	defer V.mu.RUnlock()
	return cloneRemoteMediaInfo(V.remoteMedia)
}

// GetUsersBySourceIDs resolves participant or peer IDs to names when the roster contains them
func (V *Handler) GetUsersBySourceIDs(sourceIDs []string) (map[string]string, error) {
	V.ensureInit()
	result := make(map[string]string, len(sourceIDs))

	V.mu.RLock()
	externalIDs := make(map[string]struct{})
	for _, sourceID := range sourceIDs {
		participant := V.lookupParticipant(sourceID)
		if participant == nil {
			continue
		}
		if participant.Name != "" {
			result[sourceID] = participant.Name
			continue
		}
		if participant.ExternalID != "" {
			externalIDs[participant.ExternalID] = struct{}{}
			result[sourceID] = participant.ExternalID
		}
	}
	accessToken := V.messagesAccessToken
	callID := V.callID
	V.mu.RUnlock()

	if len(externalIDs) == 0 || common.IsNullOrWhiteSpace(accessToken) {
		return result, nil
	}

	namesByExternalID, err := V.fetchParticipantNames(context.Background(), callID, accessToken, externalIDs)
	if err != nil {
		return result, err
	}

	V.mu.Lock()
	for _, participant := range V.participantsByID {
		if name := namesByExternalID[participant.ExternalID]; name != "" {
			participant.Name = name
		}
	}
	for _, sourceID := range sourceIDs {
		if participant := V.lookupParticipant(sourceID); participant != nil && participant.Name != "" {
			result[sourceID] = participant.Name
		}
	}
	V.mu.Unlock()

	return result, nil
}

// WatchEvents subscribes to signaling events emitted by the internal signaling loop
func (V *Handler) WatchEvents(ctx context.Context) <-chan platform.Event {
	V.ensureInit()
	out := make(chan platform.Event, 16)
	sub := make(chan platform.Event, 16)

	V.mu.Lock()
	id := V.nextSubscriber
	V.nextSubscriber++
	V.subscribers[id] = sub
	V.mu.Unlock()

	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				V.mu.Lock()
				delete(V.subscribers, id)
				V.mu.Unlock()
				return
			case event := <-sub:
				select {
				case out <- event:
				case <-ctx.Done():
					V.mu.Lock()
					delete(V.subscribers, id)
					V.mu.Unlock()
					return
				}
			}
		}
	}()

	return out
}

// ensureInit lazily initializes handler internals exactly once
func (V *Handler) ensureInit() {
	V.once.Do(func() {
		V.httpClient = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DialContext:           common.ResolverDialContext(),
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 20 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				MaxIdleConns:          32,
				MaxIdleConnsPerHost:   8,
				IdleConnTimeout:       90 * time.Second,
				DisableCompression:    false,
			},
		}

		proxyStr := flags.String("vk.proxy")
		if !common.IsNullOrWhiteSpace(proxyStr) {
			proxyURL, _ := url.Parse(proxyStr)
			transport, _ := V.httpClient.Transport.(*http.Transport)
			transport.Proxy = http.ProxyURL(proxyURL)
			transport.TLSClientConfig = &tls.Config{
				InsecureSkipVerify: true,
			}
		}

		V.profile = common.RandomBrowserProfile()
		V.logger().Debug("vk browser profile", "user_agent", V.profile.UserAgent, "sec_ch_ua", V.profile.SecChUa, "sec_ch_ua_platform", V.profile.SecChUaPlatform, "sec_ch_ua_mobile", V.profile.SecChUaMobile)

		V.participantsByID = make(map[int64]*vkParticipant)
		V.participantByPeer = make(map[string]int64)
		V.subscribers = make(map[int]chan platform.Event)
		V.videoTrackSlots = vkVideoTrackSlots
	})
}

// browserProfile returns the browser fingerprint currently imitated
func (V *Handler) browserProfile() common.BrowserProfile {
	V.mu.RLock()
	defer V.mu.RUnlock()
	return V.profile
}

// rotateBrowserProfile switches to a new browser fingerprint for every captcha after the first
func (V *Handler) rotateBrowserProfile() {
	V.mu.Lock()
	defer V.mu.Unlock()

	if V.captchas > 0 {
		V.profile = common.RandomBrowserProfile()
		V.logger().Debug("vk browser profile rotated", "user_agent", V.profile.UserAgent)
	}

	V.captchas++
}

// ensureParticipant returns the participant entry for the given ID, creating it if needed; mu must be held
func (V *Handler) ensureParticipant(participantID int64) *vkParticipant {
	if participant := V.participantsByID[participantID]; participant != nil {
		return participant
	}
	participant := &vkParticipant{ID: participantID}
	V.participantsByID[participantID] = participant
	return participant
}

// lookupParticipant resolves a peer or participant ID to a participant entry; mu must be held
func (V *Handler) lookupParticipant(sourceID string) *vkParticipant {
	if sourceID == "" {
		return nil
	}
	if participantID, ok := V.participantByPeer[sourceID]; ok {
		return V.participantsByID[participantID]
	}
	if parsed, err := strconv.ParseInt(sourceID, 10, 64); err == nil {
		return V.participantsByID[parsed]
	}
	return nil
}
