package config

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func testClientConfig(t *testing.T) ClientConfig {
	t.Helper()

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	platforms := NewPlatformMap()
	platforms.Set("vk", PlatformEntry{
		Platform: "vk",
		Name:     "VK",
		Priority: 5,
		Sections: Sections{"turn": json.RawMessage(`{"peers":10}`)},
	})
	platforms.Set("signal", PlatformEntry{Platform: "vkteams", SignalingOnly: true, Public: true})

	return ClientConfig{
		UUID:   "6f0f6a52-1b53-4a66-bd53-0c4e5f6a7b8c",
		Name:   "Test",
		Routes: map[string]ClientRoute{"https": {Socket: "tcp", PortHint: 8001, Name: "HTTPS"}},
		Servers: map[string]ClientServer{"main": {
			Platforms: platforms,
			PubKey:    base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
			Gateway:   "1.2.3.4:56000",
			Cloak:     "srtp",
			Fallback:  Fallback{Retries: -1, RandomizeOrder: true},
		}},
	}
}

func TestClientURLRoundTrip(t *testing.T) {
	want := testClientConfig(t)
	url, err := want.ToURL()
	if err != nil {
		t.Fatal(err)
	}

	got, err := ParseClientConfig([]byte(url))
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("round trip mismatch\n got: %+v\nwant: %+v", *got, want)
	}
}

func TestClientURLHoldsRawKey(t *testing.T) {
	cfg := testClientConfig(t)
	url, err := cfg.ToURL()
	if err != nil {
		t.Fatal(err)
	}

	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(url, urlPrefix))
	if err != nil {
		t.Fatal(err)
	}

	// The 1184-byte key stays incompressible, so the URL must be near the raw size
	if len(data) > 1184+400 {
		t.Fatalf("binary config is %d bytes, key is probably still base64", len(data))
	}
}

func TestClientURLRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"turnable://", "turnable://AAAA", "turnable://AQAA"} {
		if _, err := ParseClientConfig([]byte(raw)); err == nil {
			t.Errorf("%q: expected an error", raw)
		}
	}
}
