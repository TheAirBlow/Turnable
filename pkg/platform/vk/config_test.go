package vk

import (
	"encoding/json"
	"testing"

	"github.com/theairblow/turnable/pkg/config"
)

func TestSFUSection(t *testing.T) {
	h := &Handler{}
	err := h.Configure(config.Sections{"vk": json.RawMessage(`{"type":"sfu","buffer":"abc","clients_per_call":8,"max_calls":2,"members":2,"bandwidth":512}`)})
	if err != nil {
		t.Fatal(err)
	}
	if h.NeedsGateway() {
		t.Fatal("sfu mode relays through the call, not a gateway")
	}
	if h.section.Buffer != "abc" || h.section.ClientsPerCall != 8 || h.section.Bandwidth != 512 {
		t.Fatalf("unexpected section: %+v", h.section)
	}

	turn := &Handler{}
	if err := turn.Configure(config.Sections{"vk": json.RawMessage(`{"type":"turn"}`)}); err != nil {
		t.Fatal(err)
	}
	if !turn.NeedsGateway() {
		t.Fatal("turn mode needs the server's gateway")
	}
	if err := turn.Configure(config.Sections{"vk": json.RawMessage(`{"type":"bogus"}`)}); err == nil {
		t.Fatal("an unknown type was accepted")
	}
}
