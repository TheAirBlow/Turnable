package okcalls

import (
	"slices"
	"strings"
	"testing"
)

func TestEncodeCommandKeepsNameAndSequenceFirst(t *testing.T) {
	got, err := encodeCommand("update-media-modifiers", 3, map[string]any{"zeta": 1, "alpha": map[string]bool{"denoise": true}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"command":"update-media-modifiers","sequence":3,"alpha":{"denoise":true},"zeta":1}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestParseConversation(t *testing.T) {
	conv := ParseConversation(map[string]any{
		"id":          "683c50c9",
		"join_link":   "https://vk.com/call/join/hSVcPQ_hhtM6",
		"endpoint":    "wss://videowebrtc.okcdn.ru/ws2?conversationId=683c50c9&peerId=1&token=t",
		"client_type": "VK",
	})
	if conv.ID != "683c50c9" || conv.Link != "hSVcPQ_hhtM6" || conv.ClientType != "VK" || !strings.HasPrefix(conv.Endpoint, "wss://") {
		t.Fatalf("unexpected conversation: %+v", conv)
	}
	if got := LinkID("hSVcPQ_hhtM6/"); got != "hSVcPQ_hhtM6" {
		t.Fatalf("LinkID = %q", got)
	}
}

func TestJoinFields(t *testing.T) {
	fields := JoinFields("key", "session", "https://x/join/abc", "5", "anonymToken", "tok")
	got := map[string]string{}
	for i := 0; i+1 < len(fields); i += 2 {
		got[fields[i]] = fields[i+1]
	}
	if got["method"] != "vchat.joinConversationByLink" || got["joinLink"] != "abc" || got["protocolVersion"] != "5" || got["anonymToken"] != "tok" || got["capabilities"] != Capabilities {
		t.Fatalf("unexpected fields: %v", got)
	}
}

const sampleOffer = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:0\r\na=sendonly\r\na=ssrc:11 cname:a\r\na=ssrc:11 msid:ta-0 x\r\n" +
	"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:3\r\n" +
	"m=video 9 UDP/TLS/RTP/SAVPF 100\r\na=mid:5\r\na=recvonly\r\n" +
	"m=video 9 UDP/TLS/RTP/SAVPF 100\r\na=mid:7\r\na=sendonly\r\na=ssrc:22 cname:v\r\na=ssrc:23 cname:v\r\n"

func TestOfferParsing(t *testing.T) {
	if got := uploadMID(sampleOffer); got != "5" {
		t.Fatalf("uploadMID = %q, want 5", got)
	}
	if got := offerSSRCs(sampleOffer); !slices.Equal(got, []string{"11", "22", "23"}) {
		t.Fatalf("offerSSRCs = %v", got)
	}
	if uploadMID("v=0\r\nm=video 9 X 100\r\na=mid:1\r\na=sendonly\r\n") != "" {
		t.Fatal("a send-only section is not an upload section")
	}
}

func TestWithoutSimulcast(t *testing.T) {
	in := "m=video\r\na=rid:l recv\r\na=simulcast:recv l;m;h\r\na=mid:5\r\na=sendonly\r\n"
	if got := withoutSimulcast(in); got != "m=video\r\na=mid:5\r\na=sendonly\r\n" {
		t.Fatalf("got %q", got)
	}
}

func TestSignalingURL(t *testing.T) {
	got := signalingURL(Params{Endpoint: "wss://h/ws2?conversationId=c&token=t", Version: 6, ClientType: "PORTAL"})
	for _, want := range []string{"conversationId=c", "token=t", "version=6", "clientType=PORTAL", "capabilities=" + Capabilities, "platform=WEB"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%s lacks %s", got, want)
		}
	}
}
