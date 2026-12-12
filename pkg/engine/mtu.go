package engine

import (
	"fmt"

	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/turn"
	"github.com/theairblow/turnable/pkg/signal"
	"github.com/theairblow/turnable/pkg/transport"
)

// WireGuardOverhead is what WireGuard adds to each packet inside a tunneled datagram
const WireGuardOverhead = 16 + 16 // data message header and authentication tag

// MTULayer is one layer's share of the per-packet overhead
type MTULayer struct {
	Name     string // Layer name
	Overhead int    // Bytes the layer adds
}

// MTUReport is the overhead breakdown of one way of reaching a server
type MTUReport struct {
	ServerID string     // Server ID, empty for the generic stack
	EntryID  string     // Platform entry ID, empty for the generic stack
	LinkMTU  int        // MTU of the underlying network path
	Layers   []MTULayer // Layers from the wire inwards
	Datagram int        // Largest datagram a UDP route carries without being dropped
}

// ComputeMTU breaks down per-packet overhead, assuming a TURN platform when entry is nil
func ComputeMTU(connType string, entry *config.PlatformEntry, cloakID string, linkMTU int) (MTUReport, error) {
	r := MTUReport{LinkMTU: linkMTU}

	peerMTU := turn.PeerMTU(linkMTU, false, true)
	if entry != nil {
		handler, err := platform.NewHandler(*entry)
		if err != nil {
			return r, err
		}
		if reporter, ok := handler.(platform.MTUReporter); ok {
			peerMTU = reporter.PeerMTU(linkMTU)
		}
	}
	ipUDP := turn.IPv4UDPOverhead
	r.Layers = append(r.Layers, MTULayer{"ip/udp", ipUDP}, MTULayer{"platform", linkMTU - ipUDP - peerMTU})

	if cloakID == "" {
		cloakID = "none"
	}
	c, err := cloak.GetHandler(cloakID)
	if err != nil {
		return r, fmt.Errorf("cloak %s: %w", cloakID, err)
	}
	r.Layers = append(r.Layers, MTULayer{"cloak (" + cloakID + ")", c.Overhead()})

	if connType != config.TypeDirect {
		r.Layers = append(r.Layers, MTULayer{"signaling", signal.Overhead}, MTULayer{"transport", transport.DatagramOverhead})
	}

	r.Datagram = linkMTU
	for _, l := range r.Layers {
		r.Datagram -= l.Overhead
	}
	return r, nil
}

// ClientMTU reports the overhead of every data platform a client config can use
func ClientMTU(cfg *config.ClientConfig, linkMTU int) ([]MTUReport, error) {
	var out []MTUReport
	for _, choice := range cfg.Choices() {
		entry := cfg.Entry(choice)
		r, err := ComputeMTU(cfg.ConnType(), &entry, cfg.Servers[choice.ServerID].Cloak, linkMTU)
		if err != nil {
			return nil, fmt.Errorf("server %s, platform %s: %w", choice.ServerID, choice.EntryID, err)
		}
		r.ServerID, r.EntryID = choice.ServerID, choice.EntryID
		out = append(out, r)
	}
	return out, nil
}
