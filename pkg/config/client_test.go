package config

import (
	"crypto/mlkem"
	"encoding/base64"
	"slices"
	"testing"
)

func platformSpecConfig(t *testing.T) *ClientConfig {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	entry := func(priority string) string {
		return `{"platform":"vk","priority":` + priority + `,"vk":{"type":"turn"},"turn":{"peers":1}}`
	}
	raw := `{"servers":{"main":{"platforms":{"a":` + entry("3") + `,"b":` + entry("2") + `,"c":` + entry("1") + `},"pub_key":"` +
		base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()) + `","gateway":"203.0.113.1:5000"}},` +
		`"uuid":"550e8400-e29b-41d4-a716-446655440000","routes":{"r":{"socket":"tcp"}}}`
	cfg, err := ParseClientConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestPlatformSpec(t *testing.T) {
	cfg := platformSpecConfig(t)

	tests := []struct {
		spec string
		want []string
	}{
		{"", []string{"a", "b", "c"}},
		{"c,@", []string{"c", "a", "b"}},
		{"main/b,@", []string{"b", "a", "c"}},
		{"!main/a", []string{"b", "c"}},
		{"!other/a", []string{"a", "b", "c"}},
		{"!a", []string{"b", "c"}},
		{"@,!b", []string{"a", "c"}},
		{"gone,b", []string{"b"}},
		{"b,!gone", []string{"b"}},
	}
	for _, tt := range tests {
		order, err := cfg.PlatformSpec("", tt.spec)
		if err != nil {
			t.Fatalf("%q: %v", tt.spec, err)
		}

		var got []string
		for _, ch := range order {
			got = append(got, ch.EntryID)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%q = %v, want %v", tt.spec, got, tt.want)
		}
	}

	for _, spec := range []string{"gone", "c,!c", "!a,!b,!c"} {
		if _, err := cfg.PlatformSpec("", spec); err == nil {
			t.Errorf("%q matched nothing but was accepted", spec)
		}
	}
}

func TestSignalingOrder(t *testing.T) {
	cfg := platformSpecConfig(t)
	server := cfg.Servers["main"]

	// signaling_only entries come first, then the rest by priority, and the platform asking is left out
	only := server.Platforms
	entry, _ := only.Get("c")
	entry.SignalingOnly = true
	only.Set("c", entry)
	server.Platforms = only

	if got := server.SignalingOrder("a"); !slices.Equal(got, []string{"c", "b"}) {
		t.Errorf("order = %v, want [c b]", got)
	}

	entry, _ = only.Get("b")
	entry.Priority = 5
	only.Set("b", entry)
	if got := server.SignalingOrder("zzz"); !slices.Equal(got, []string{"c", "b", "a"}) {
		t.Errorf("order = %v, want [c b a]", got)
	}

	server.Fallback.RandomizeOrder = true
	seen := map[string]bool{}
	for range 100 {
		got := server.SignalingOrder("b")
		if got[0] != "c" {
			t.Fatalf("signaling_only entry is not first: %v", got)
		}
		seen[got[1]] = true
	}
	if len(seen) == 0 {
		t.Fatal("no order produced")
	}
}

func TestValidateHostPort(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:5000", "[::1]:5000", "gateway.example.com:5000"} {
		if err := validateHostPort("gateway", addr); err != nil {
			t.Errorf("validateHostPort(%q) failed: %v", addr, err)
		}
	}

	for _, addr := range []string{"", "gateway.example.com", ":5000", "   :5000", "bad host:5000", "gateway.example.com:70000"} {
		if err := validateHostPort("gateway", addr); err == nil {
			t.Errorf("validateHostPort(%q) succeeded, want error", addr)
		}
	}
}
