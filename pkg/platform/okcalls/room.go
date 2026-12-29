package okcalls

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/interceptor"
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
	"github.com/theairblow/turnable/pkg/peer"
	"github.com/theairblow/turnable/pkg/platform/sfu"
)

// Media framing of the fake screencast datagrams ride on
const (
	rtpPayloadMax = 1200 // Largest RTP payload sent
	vp8Descriptor = 0x10 // VP8 payload descriptor with the start of partition bit set
	vp8Interframe = 0x01 // First byte of a VP8 payload header that marks an interframe
	frameOverhead = 2    // Bytes of fake VP8 framing in front of every datagram
	vp8Payload    = 100  // Payload type VK offers VP8 on
	rtpClock      = 90000
	inboxSize     = 1024 // Datagrams buffered for the reader
	connectWait   = 30 * time.Second
)

// tweakSettings lets tests adjust the WebRTC settings
var tweakSettings func(*webrtc.SettingEngine)

var _ sfu.Room = (*Room)(nil)

// MTU is the largest datagram a room carries
const MTU = rtpPayloadMax - frameOverhead

// Params describes how to reach a call's signaling server
type Params struct {
	Endpoint   string       // Signaling websocket URL returned by the calls API
	Link       string       // Join link of the call
	Version    int          // Calls protocol version
	ClientType string       // Client type reported to the server, such as VK
	Origin     string       // Origin header of the websocket request
	UserAgent  string       // User-Agent header of the websocket request
	Bandwidth  float64      // Outbound rate limit of the room in bytes/sec, 0 for unlimited
	Log        *slog.Logger // Logger, the default one when nil
}

// Room is a joined call that carries datagrams as a screencast through the platform's SFU
type Room struct {
	p    Params
	log  *slog.Logger
	sig  *signaling
	api  *webrtc.API
	done chan struct{}
	once sync.Once
	in   chan sfu.Packet

	negMu sync.Mutex // serializes negotiations
	pc    atomic.Pointer[webrtc.PeerConnection]
	track atomic.Pointer[webrtc.TrackLocalStaticRTP]

	layoutMu    sync.Mutex // guards the two fields below
	layoutBusy  bool       // a display layout request is in flight
	layoutDirty bool       // the participants changed while it was

	connected chan struct{} // closed once the media path is up
	connOnce  sync.Once

	mu           sync.Mutex
	self         string
	participants map[string]bool

	seq   atomic.Uint32
	start time.Time
}

// Connect joins a call and brings its media path up
func Connect(ctx context.Context, p Params) (*Room, error) {
	if p.Log == nil {
		p.Log = slog.Default()
	}
	api, err := newAPI()
	if err != nil {
		return nil, err
	}

	header := http.Header{}
	header.Set("Origin", p.Origin)
	header.Set("User-Agent", p.UserAgent)
	sig, err := dialSignaling(ctx, signalingURL(p), header, p.Log)
	if err != nil {
		return nil, fmt.Errorf("signaling: %w", err)
	}

	r := &Room{
		p:            p,
		log:          p.Log,
		sig:          sig,
		api:          api,
		done:         make(chan struct{}),
		in:           make(chan sfu.Packet, inboxSize),
		connected:    make(chan struct{}),
		participants: map[string]bool{},
		start:        time.Now(),
	}
	go r.serve()
	go func() {
		<-sig.done
		r.shutdown()
	}()

	if err := r.setup(ctx); err != nil {
		_ = r.Close()
		return nil, err
	}
	return r, nil
}

// signalingURL adds the client parameters the signaling server expects to the endpoint
func signalingURL(p Params) string {
	u, err := url.Parse(p.Endpoint)
	if err != nil {
		return p.Endpoint
	}
	q := u.Query()
	q.Set("platform", "WEB")
	q.Set("appVersion", "0.0.0")
	q.Set("version", strconv.Itoa(p.Version))
	q.Set("device", "browser")
	q.Set("capabilities", Capabilities)
	q.Set("clientType", p.ClientType)
	q.Set("tgt", "start")
	u.RawQuery = q.Encode()
	return u.String()
}

// setup runs the commands every client sends after joining, then waits for the media path
func (r *Room) setup(ctx context.Context) error {
	if _, err := r.sig.command(ctx, "allocate-consumer", map[string]any{"capabilities": consumerCapabilities}); err != nil {
		return err
	}
	if err := r.mediaSettings(ctx, false); err != nil {
		return err
	}
	if _, err := r.sig.command(ctx, "update-media-modifiers", map[string]any{"mediaModifiers": map[string]bool{"denoise": true, "denoiseAnn": true}}); err != nil {
		return err
	}

	select {
	case <-r.connected:
	case <-r.done:
		return errors.New("the call ended before the media path came up")
	case <-r.sig.done:
		return r.sig.cause()
	case <-time.After(connectWait):
		return errors.New("timed out waiting for the media path")
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := r.mediaSettings(ctx, true); err != nil {
		return err
	}
	r.refreshLayout()
	return nil
}

// consumerCapabilities is the feature set announced to the SFU
var consumerCapabilities = map[string]any{
	"estimatedPerformanceIndex":              0,
	"audioMix":                               true,
	"consumerUpdate":                         true,
	"producerNotificationDataChannelVersion": 8,
	"producerCommandDataChannelVersion":      3,
	"consumerScreenDataChannelVersion":       1,
	"producerScreenDataChannelVersion":       1,
	"asrDataChannelVersion":                  1,
	"animojiDataChannelVersion":              2,
	"animojiBackendRender":                   true,
	"onDemandTracks":                         true,
	"unifiedPlan":                            true,
	"singleSession":                          true,
	"videoTracksCount":                       36,
	"red":                                    true,
	"audioShare":                             true,
	"fastScreenShare":                        true,
	"videoSuspend":                           true,
	"simulcast":                              true,
	"simulcastNativeOrder":                   true,
	"consumerFastScreenShare":                false,
	"consumerFastScreenShareQualityOnDemand": false,
	"transparentAudio":                       true,
}

// mediaSettings announces whether this participant is sharing its screen
func (r *Room) mediaSettings(ctx context.Context, screen bool) error {
	_, err := r.sig.command(ctx, "change-media-settings", map[string]any{"mediaSettings": map[string]bool{
		"isAudioEnabled":             false,
		"isVideoEnabled":             false,
		"isScreenSharingEnabled":     screen,
		"isFastScreenSharingEnabled": false,
		"isAudioSharingEnabled":      false,
		"isAnimojiEnabled":           false,
	}})
	return err
}

// serve handles notifications until signaling ends
func (r *Room) serve() {
	for msg := range r.sig.notifications {
		if err := r.handle(msg); err != nil {
			r.log.Warn("okcalls notification failed", "notification", msg.Notification, "error", err)
		}
	}
}

// participantRef is a participant as notifications describe it
type participantRef struct {
	ID     json.Number `json:"id"`
	PeerID struct {
		ID json.Number `json:"id"`
	} `json:"peerId"`
}

// handle reacts to one notification
func (r *Room) handle(msg message) error {
	r.log.Debug("okcalls notification", "notification", msg.Notification, "bytes", len(msg.Raw))
	switch msg.Notification {
	case "connection":
		var n struct {
			PeerID       struct{ ID json.Number } `json:"peerId"`
			Conversation struct {
				Topology     string           `json:"topology"`
				Participants []participantRef `json:"participants"`
			} `json:"conversation"`
		}
		if err := json.Unmarshal(msg.Raw, &n); err != nil {
			return err
		}
		r.mu.Lock()
		for _, p := range n.Conversation.Participants {
			if p.PeerID.ID == n.PeerID.ID && n.PeerID.ID != "" {
				r.self = p.ID.String()
			} else {
				r.participants[p.ID.String()] = true
			}
		}
		r.mu.Unlock()
		r.refreshLayout()
		if n.Conversation.Topology != "" && n.Conversation.Topology != "SERVER" {
			// a small call starts peer to peer, only the SFU carries our datagrams
			ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
			defer cancel()
			if _, err := r.sig.command(ctx, "switch-topology", map[string]any{"topology": "SERVER", "force": false}); err != nil {
				return fmt.Errorf("switch to the SFU: %w", err)
			}
		}
	case "topology-changed":
		var n struct {
			Topology string `json:"topology"`
		}
		if err := json.Unmarshal(msg.Raw, &n); err != nil {
			return err
		}
		if n.Topology == "SERVER" {
			ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
			defer cancel()
			_, err := r.sig.command(ctx, "allocate-consumer", map[string]any{"capabilities": consumerCapabilities})
			return err
		}
	case "producer-updated":
		var n struct {
			Description string `json:"description"`
			SessionID   string `json:"sessionId"`
		}
		if err := json.Unmarshal(msg.Raw, &n); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
		defer cancel()
		return r.negotiate(ctx, n.SessionID, n.Description)
	case "participant-joined", "participant-added":
		var n struct {
			ParticipantID json.Number    `json:"participantId"`
			Participant   participantRef `json:"participant"`
		}
		if err := json.Unmarshal(msg.Raw, &n); err != nil {
			return err
		}
		id := n.Participant.ID.String()
		if id == "" {
			id = n.ParticipantID.String()
		}
		r.addParticipant(id)
	case "media-settings-changed":
		r.refreshLayout()
	case "hungup":
		var n struct {
			ParticipantID json.Number `json:"participantId"`
		}
		if err := json.Unmarshal(msg.Raw, &n); err != nil {
			return err
		}
		r.mu.Lock()
		gone := n.ParticipantID.String() == r.self
		delete(r.participants, n.ParticipantID.String())
		r.mu.Unlock()
		if gone {
			r.shutdown()
		}
	case "closed-conversation":
		r.shutdown()
	}
	return nil
}

// addParticipant starts receiving a participant's screen
func (r *Room) addParticipant(id string) {
	if id == "" {
		return
	}
	r.mu.Lock()
	if id == r.self {
		r.mu.Unlock()
		return
	}
	r.participants[id] = true
	r.mu.Unlock()
	r.refreshLayout()
}

// refreshLayout asks the SFU to forward the screen of every other participant
func (r *Room) refreshLayout() {
	r.layoutMu.Lock()
	if r.layoutBusy {
		r.layoutDirty = true
		r.layoutMu.Unlock()
		return
	}
	r.layoutBusy = true
	r.layoutMu.Unlock()
	go r.sendLayouts()
}

// sendLayouts sends display layouts until no participant change is left unsent
func (r *Room) sendLayouts() {
	for {
		r.mu.Lock()
		ids := make([]string, 0, len(r.participants))
		for id := range r.participants {
			ids = append(ids, id)
		}
		r.mu.Unlock()
		sort.Strings(ids)

		if len(ids) > 0 {
			layouts := make(map[string]string, len(ids))
			for _, id := range ids {
				layouts[id+":sSCREEN"] = "p=1:sz=1280x720"
			}
			ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
			if _, err := r.sig.command(ctx, "update-display-layout", map[string]any{"layouts": layouts}); err != nil {
				r.log.Debug("okcalls display layout failed", "error", err)
			}
			cancel()
		}

		r.layoutMu.Lock()
		if !r.layoutDirty {
			r.layoutBusy = false
			r.layoutMu.Unlock()
			return
		}
		r.layoutDirty = false
		r.layoutMu.Unlock()
	}
}

// ssrcPattern finds the SSRCs an offer declares
var ssrcPattern = regexp.MustCompile(`(?m)^a=ssrc:(\d+) `)

// browserStyle rewrites an answer the way a browser words it, the SFU's parser is strict about its shape
func browserStyle(sdp string) string {
	lines := strings.Split(withoutSimulcast(sdp), "\r\n")
	var fingerprint string
	for _, line := range lines {
		if strings.HasPrefix(line, "a=fingerprint:") {
			fingerprint = line
			break
		}
	}

	// sections are rewritten one at a time, the first block is the session header
	var sections [][]string
	cur := []string{}
	for _, line := range lines {
		if strings.HasPrefix(line, "m=") {
			sections = append(sections, cur)
			cur = []string{}
		}
		cur = append(cur, line)
	}
	sections = append(sections, cur)

	var out []string
	for i, sec := range sections {
		if i == 0 {
			for _, line := range sec {
				switch {
				case strings.HasPrefix(line, "a=fingerprint:"):
					continue
				case strings.HasPrefix(line, "o="):
					line = "o=- " + strings.Fields(line)[1] + " 2 IN IP4 127.0.0.1"
				case line == "a=msid-semantic:WMS *":
					line = "a=msid-semantic: WMS *"
				}
				out = append(out, line)
			}
			continue
		}

		application := strings.HasPrefix(sec[0], "m=application")
		sends := false
		hasSSRC := false
		for _, line := range sec {
			sends = sends || line == "a=sendonly"
			hasSSRC = hasSSRC || strings.HasPrefix(line, "a=ssrc:")
		}
		for _, line := range sec {
			switch {
			case strings.HasPrefix(line, "a=rtcp-rsize"), strings.HasPrefix(line, "a=max-message-size"), application && line == "a=sendrecv":
				continue
			case line == "a=sendonly" && !hasSSRC:
				line = "a=inactive"
			}
			out = append(out, line)
			switch {
			case strings.HasPrefix(line, "c=IN") && !application:
				out = append(out, "a=rtcp:9 IN IP4 0.0.0.0")
			case strings.HasPrefix(line, "a=ice-pwd:"):
				out = append(out, "a=ice-options:trickle", fingerprint)
			}
		}
		if sends && hasSSRC && strings.HasPrefix(sec[0], "m=video") {
			out = append(out, uploadLayers...)
		}
	}
	return strings.Join(out, "\r\n")
}

// uploadLayers is the simulcast declaration the SFU requires on the upload section of an answer
var uploadLayers = []string{
	"a=rid:l send max-width=320;max-height=180;max-fps=25;max-br=180000",
	"a=rid:m send max-width=640;max-height=360;max-fps=25;max-br=500000",
	"a=rid:h send max-width=1280;max-height=720;max-fps=25;max-br=1200000",
	"a=simulcast:send l;m;h",
}

// withoutSimulcast drops the simulcast lines pion echoes back from an offer, the upload is a single stream
func withoutSimulcast(sdp string) string {
	lines := strings.Split(sdp, "\r\n")
	kept := lines[:0]
	for _, line := range lines {
		if !strings.HasPrefix(line, "a=rid:") && !strings.HasPrefix(line, "a=simulcast:") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\r\n")
}

// offerSSRCs lists the distinct SSRCs of an SDP in order of appearance
func offerSSRCs(sdp string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range ssrcPattern.FindAllStringSubmatch(sdp, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// uploadMID returns the MID of the video section the offer opens for this participant to send on
func uploadMID(sdp string) string {
	for _, section := range strings.Split(sdp, "\nm=")[1:] {
		if !strings.HasPrefix(section, "video") || !strings.Contains(section, "\na=recvonly") {
			continue
		}
		for _, line := range strings.Split(section, "\n") {
			if mid, ok := strings.CutPrefix(strings.TrimSpace(line), "a=mid:"); ok {
				return mid
			}
		}
	}
	return ""
}

// audioSlots returns the MIDs of the audio sections the offer opens for this participant to send on
func audioSlots(sdp string) []string {
	var out []string
	for _, section := range strings.Split(sdp, "\nm=")[1:] {
		if !strings.HasPrefix(section, "audio") || !strings.Contains(section, "\na=recvonly") {
			continue
		}
		for _, line := range strings.Split(section, "\n") {
			if mid, ok := strings.CutPrefix(strings.TrimSpace(line), "a=mid:"); ok {
				out = append(out, mid)
			}
		}
	}
	return out
}

// negotiate answers an offer from the SFU
func (r *Room) negotiate(ctx context.Context, sessionID, offer string) error {
	r.negMu.Lock()
	defer r.negMu.Unlock()

	pc := r.pc.Load()
	if pc == nil {
		var err error
		if pc, err = r.api.NewPeerConnection(webrtc.Configuration{}); err != nil {
			return err
		}
		r.pc.Store(pc)
		pc.OnTrack(r.onTrack)
		pc.OnICEConnectionStateChange(func(s webrtc.ICEConnectionState) { r.log.Debug("okcalls ice", "state", s.String()) })
		pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
			r.log.Debug("okcalls peer connection", "state", s.String())
			switch s {
			case webrtc.PeerConnectionStateConnected:
				r.connOnce.Do(func() { close(r.connected) })
			case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
				r.shutdown()
			}
		})
	}

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offer}); err != nil {
		return fmt.Errorf("apply offer: %w", err)
	}
	if err := r.attachUpload(pc, uploadMID(offer), audioSlots(offer)); err != nil {
		return err
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		return err
	}
	if err := pc.SetLocalDescription(answer); err != nil {
		return err
	}
	_, err = r.sig.command(ctx, "accept-producer", map[string]any{
		"description": browserStyle(pc.LocalDescription().SDP),
		"sessionId":   sessionID,
		"ssrcs":       offerSSRCs(offer),
	})
	return err
}

// attachUpload points the offered upload section at the screencast track
func (r *Room) attachUpload(pc *webrtc.PeerConnection, mid string, audio []string) error {
	if r.track.Load() != nil {
		return nil
	}
	if mid == "" {
		return errors.New("the offer has no section to send a screencast on")
	}
	track, err := webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: rtpClock}, "screen", "screen")
	if err != nil {
		return err
	}
	sender, err := pc.AddTrack(track)
	if err != nil {
		return fmt.Errorf("attach screencast: %w", err)
	}
	for _, t := range pc.GetTransceivers() {
		if t.Sender() == sender && t.Mid() != mid {
			return fmt.Errorf("screencast landed on section %s, the offer opens %s", t.Mid(), mid)
		}
	}
	for i, slot := range audio {
		silent, err := webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus, ClockRate: 48000, Channels: 2}, fmt.Sprintf("audio-%d", i), "screen")
		if err != nil {
			return err
		}
		audioSender, err := pc.AddTrack(silent)
		if err != nil {
			return fmt.Errorf("attach audio slot %s: %w", slot, err)
		}
		for _, t := range pc.GetTransceivers() {
			if t.Sender() == audioSender && t.Mid() != slot {
				return fmt.Errorf("audio track landed on section %s, the offer opens %s", t.Mid(), slot)
			}
		}
	}
	r.track.Store(track)
	return nil
}

// onTrack reads the datagrams riding on forwarded screencasts
func (r *Room) onTrack(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
	audio := track.Kind() == webrtc.RTPCodecTypeAudio
	for {
		pkt, _, err := track.ReadRTP()
		if err != nil {
			return
		}
		if audio || len(pkt.Payload) < frameOverhead || pkt.Payload[0] != vp8Descriptor || pkt.Payload[1] != vp8Interframe {
			continue
		}
		select {
		case r.in <- sfu.Packet{Data: append([]byte(nil), pkt.Payload[frameOverhead:]...)}:
		default:
		}
	}
}

// Link returns the join link of the call
func (r *Room) Link() string { return r.p.Link }

// Packets returns the datagrams forwarded from other participants
func (r *Room) Packets() <-chan sfu.Packet { return r.in }

// MTU returns the largest datagram Publish accepts
func (r *Room) MTU() int { return MTU }

// Limits returns the outbound limit of the room
func (r *Room) Limits() peer.Limits { return peer.Limits{Bandwidth: r.p.Bandwidth} }

// Done is closed once the room ended
func (r *Room) Done() <-chan struct{} { return r.done }

// Publish sends a datagram to every other participant as one frame of the screencast
func (r *Room) Publish(data []byte) error {
	select {
	case <-r.done:
		return peer.ErrClosed
	default:
	}
	if len(data) > MTU {
		return fmt.Errorf("datagram of %d bytes exceeds the room MTU %d", len(data), MTU)
	}
	track := r.track.Load()
	if track == nil {
		return errors.New("room is not connected")
	}

	payload := make([]byte, frameOverhead+len(data))
	payload[0], payload[1] = vp8Descriptor, vp8Interframe
	copy(payload[frameOverhead:], data)
	return track.WriteRTP(&rtp.Packet{
		Header: rtp.Header{
			Version:        2,
			Marker:         true,
			PayloadType:    vp8Payload,
			SequenceNumber: uint16(r.seq.Add(1)),
			Timestamp:      uint32(time.Since(r.start).Milliseconds()) * (rtpClock / 1000),
		},
		Payload: payload,
	})
}

// shutdown ends the room
func (r *Room) shutdown() {
	r.once.Do(func() {
		close(r.done)
		if pc := r.pc.Load(); pc != nil {
			_ = pc.Close()
		}
		r.sig.close()
	})
}

// Close leaves the call
func (r *Room) Close() error {
	select {
	case <-r.done:
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, _ = r.sig.command(ctx, "hangup", map[string]any{"reason": "HUNGUP"})
		cancel()
	}
	r.shutdown()
	return nil
}

// newAPI builds the WebRTC stack offering VP8 and Opus the way the web client does
func newAPI() (*webrtc.API, error) {
	me := &webrtc.MediaEngine{}
	video := webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{
			MimeType:  webrtc.MimeTypeVP8,
			ClockRate: rtpClock,
			RTCPFeedback: []webrtc.RTCPFeedback{
				{Type: "goog-remb"}, {Type: "transport-cc"}, {Type: "ccm", Parameter: "fir"}, {Type: "nack"}, {Type: "nack", Parameter: "pli"},
			},
		},
		PayloadType: vp8Payload,
	}
	audio := webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{
			MimeType:     webrtc.MimeTypeOpus,
			ClockRate:    48000,
			Channels:     2,
			SDPFmtpLine:  "minptime=10;useinbandfec=1",
			RTCPFeedback: []webrtc.RTCPFeedback{{Type: "transport-cc"}},
		},
		PayloadType: 111,
	}
	if err := me.RegisterCodec(video, webrtc.RTPCodecTypeVideo); err != nil {
		return nil, err
	}
	if err := me.RegisterCodec(audio, webrtc.RTPCodecTypeAudio); err != nil {
		return nil, err
	}
	for _, ext := range []struct {
		uri  string
		kind webrtc.RTPCodecType
	}{
		{"http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01", webrtc.RTPCodecTypeVideo},
		{"http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01", webrtc.RTPCodecTypeAudio},
		{"http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time", webrtc.RTPCodecTypeVideo},
		{"urn:ietf:params:rtp-hdrext:ssrc-audio-level", webrtc.RTPCodecTypeAudio},
	} {
		if err := me.RegisterHeaderExtension(webrtc.RTPHeaderExtensionCapability{URI: ext.uri}, ext.kind); err != nil {
			return nil, err
		}
	}

	ir := &interceptor.Registry{}
	if err := webrtc.RegisterDefaultInterceptors(me, ir); err != nil {
		return nil, err
	}
	se := webrtc.SettingEngine{}
	se.SetICETimeouts(10*time.Second, 30*time.Second, 2*time.Second)
	se.SetAnsweringDTLSRole(webrtc.DTLSRoleClient)
	se.SetICEMaxBindingRequests(60)
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6, webrtc.NetworkTypeTCP4, webrtc.NetworkTypeTCP6})
	if tweakSettings != nil {
		tweakSettings(&se)
	}
	return webrtc.NewAPI(webrtc.WithMediaEngine(me), webrtc.WithInterceptorRegistry(ir), webrtc.WithSettingEngine(se)), nil
}
