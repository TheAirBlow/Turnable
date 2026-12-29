package okcalls

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pion/webrtc/v4"
)

func init() {
	tweakSettings = func(se *webrtc.SettingEngine) { se.SetIncludeLoopbackCandidate(true) }
}

// fakeSFU speaks enough of the calls protocol to forward the screencast of one session to the others
type fakeSFU struct {
	t        *testing.T
	mu       sync.Mutex
	sessions []*fakeSession
	layouts  chan string
}

// fakeSession is one participant connected to a fakeSFU
type fakeSession struct {
	f    *fakeSFU
	conn *websocket.Conn
	wmu  sync.Mutex
	pc   *webrtc.PeerConnection
	slot *webrtc.TrackLocalStaticRTP
	id   int
}

func (s *fakeSession) send(v any) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.WriteJSON(v)
}

func (f *fakeSFU) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	f.mu.Lock()
	s := &fakeSession{f: f, conn: conn, id: 1000 + len(f.sessions)}
	var others []map[string]any
	for _, o := range f.sessions {
		others = append(others, map[string]any{"id": o.id, "peerId": map[string]any{"id": o.id + 5000}})
	}
	f.sessions = append(f.sessions, s)
	f.mu.Unlock()

	if !strings.Contains(r.URL.RawQuery, "clientType=VK") {
		f.t.Errorf("signaling URL lacks client parameters: %s", r.URL.RawQuery)
	}

	participants := append(others, map[string]any{"id": s.id, "peerId": map[string]any{"id": s.id + 5000}})
	s.send(map[string]any{"type": "notification", "notification": "connection", "peerId": map[string]any{"id": s.id + 5000},
		"conversation": map[string]any{"participants": participants}})
	for _, o := range f.sessions[:len(f.sessions)-1] {
		o.send(map[string]any{"type": "notification", "notification": "participant-joined", "participantId": s.id,
			"participant": map[string]any{"id": s.id}})
	}

	for {
		var cmd struct {
			Command     string          `json:"command"`
			Sequence    int             `json:"sequence"`
			Description string          `json:"description"`
			Layouts     json.RawMessage `json:"layouts"`
		}
		if err := conn.ReadJSON(&cmd); err != nil {
			return
		}
		s.send(map[string]any{"type": "response", "response": cmd.Command, "sequence": cmd.Sequence})
		switch cmd.Command {
		case "allocate-consumer":
			go s.offer()
		case "accept-producer":
			if !strings.Contains(cmd.Description, "a=rid:h send max-width=1280") || !strings.Contains(cmd.Description, "a=simulcast:send l;m;h") {
				f.t.Errorf("the answer does not declare the upload layers")
			}
			if n := strings.Count(cmd.Description, "a=sendonly"); n != 3 {
				f.t.Errorf("the answer sends on %d sections, want 3", n)
			}
			answer := regexp.MustCompile(`a=(rid|simulcast):[^\r]*\r\n`).ReplaceAllString(cmd.Description, "")
			if err := s.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answer}); err != nil {
				f.t.Errorf("fake SFU rejected the answer: %v", err)
			}
		case "update-display-layout":
			select {
			case f.layouts <- string(cmd.Layouts):
			default:
			}
		}
	}
}

// offer builds an offer shaped like VK's: a data channel, an upload section and a forwarding slot
func (s *fakeSession) offer() {
	t := s.f.t
	me := &webrtc.MediaEngine{}
	vp8 := webrtc.RTPCodecParameters{RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000}, PayloadType: 100}
	if err := me.RegisterCodec(vp8, webrtc.RTPCodecTypeVideo); err != nil {
		t.Error(err)
		return
	}
	if err := me.RegisterCodec(webrtc.RTPCodecParameters{RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus, ClockRate: 48000, Channels: 2}, PayloadType: 111}, webrtc.RTPCodecTypeAudio); err != nil {
		t.Error(err)
		return
	}
	se := webrtc.SettingEngine{}
	se.SetLite(true)
	se.SetIncludeLoopbackCandidate(true)
	api := webrtc.NewAPI(webrtc.WithMediaEngine(me), webrtc.WithSettingEngine(se))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Error(err)
		return
	}
	s.pc = pc

	if _, err := pc.CreateDataChannel("fake", nil); err != nil {
		t.Error(err)
		return
	}
	if _, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeVideo, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly}); err != nil {
		t.Error(err)
		return
	}
	if _, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeAudio, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly}); err != nil {
		t.Error(err)
		return
	}
	if _, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeAudio, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionRecvonly}); err != nil {
		t.Error(err)
		return
	}
	s.slot, _ = webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000}, "pat-0", "pat-0")
	if _, err := pc.AddTransceiverFromTrack(s.slot, webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionSendonly}); err != nil {
		t.Error(err)
		return
	}
	pc.OnTrack(func(tr *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		for {
			pkt, _, err := tr.ReadRTP()
			if err != nil {
				return
			}
			s.f.mu.Lock()
			others := append([]*fakeSession(nil), s.f.sessions...)
			s.f.mu.Unlock()
			for _, o := range others {
				if o != s && o.slot != nil {
					_ = o.slot.WriteRTP(pkt)
				}
			}
		}
	})

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		t.Error(err)
		return
	}
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(offer); err != nil {
		t.Error(err)
		return
	}
	<-gathered
	s.send(map[string]any{"type": "notification", "notification": "producer-updated", "sessionId": "1", "description": pc.LocalDescription().SDP})
}

func connectRoom(t *testing.T, url string) *Room {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r, err := Connect(ctx, Params{Endpoint: url, Link: "link", Version: 5, ClientType: "VK", Origin: "https://vk.ru", UserAgent: "test"})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func expect(t *testing.T, from, to *Room, msg string) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case pkt := <-to.Packets():
			if string(pkt.Data) == msg {
				return
			}
		case <-tick.C:
			if err := from.Publish([]byte(msg)); err != nil {
				t.Fatalf("publish: %v", err)
			}
		case <-deadline:
			t.Fatalf("%q never arrived", msg)
		}
	}
}

func TestScreencastCarriesDatagramsBetweenRooms(t *testing.T) {
	f := &fakeSFU{t: t, layouts: make(chan string, 8)}
	srv := httptest.NewServer(f)
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws2?conversationId=c&peerId=1&token=t"

	a := connectRoom(t, url)
	b := connectRoom(t, url)

	expect(t, a, b, "from a")
	expect(t, b, a, "from b")

	select {
	case layout := <-f.layouts:
		if !strings.Contains(layout, fmt.Sprintf("%d:sSCREEN", 1000)) && !strings.Contains(layout, fmt.Sprintf("%d:sSCREEN", 1001)) {
			t.Fatalf("layout does not request a screen: %s", layout)
		}
	default:
		t.Fatal("no display layout was requested")
	}
}
