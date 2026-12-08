package probe

import (
	"context"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/pion/stun/v3"
)

const (
	turnPrefix       = "turn:" // URL prefix selecting a TURN server probe
	sfuPrefix        = "sfu:"  // URL prefix selecting an SFU server probe
	turnDefaultPort  = "3478"  // Port used when a TURN target has none
	stunAttempts     = 3       // Times the requests are sent before giving up
	udpTransportCode = 17      // REQUESTED-TRANSPORT protocol number for UDP
)

// probeSTUN sends STUN requests to every IPv4 address of a target, which needs a port if defaultPort is empty
func (p *Prober) probeSTUN(ctx context.Context, raw, target, defaultPort string, build func() ([]*stun.Message, error)) URLResult {
	res := URLResult{URL: raw}

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, defaultPort
	}
	if host == "" || port == "" {
		res.Error = "invalid target"
		return res
	}

	ips, err := p.resolve(ctx, host)
	if err != nil {
		res.Error = shortErr(err)
		return res
	}

	p.probeIPs(&res, ips, func(ip string) IPResult {
		return p.exchange(ctx, ip, port, build)
	})
	return res
}

// turnRequests builds an unauthenticated Allocate request
func turnRequests() ([]*stun.Message, error) {
	req, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodAllocate, stun.ClassRequest),
	)
	if err != nil {
		return nil, err
	}
	req.Add(stun.AttrRequestedTransport, []byte{udpTransportCode, 0, 0, 0})
	return []*stun.Message{req}, nil
}

// sfuRequests builds a bare Binding request and an ICE check with made up credentials, as SFUs differ in which they answer
func sfuRequests() ([]*stun.Message, error) {
	bare, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	if err != nil {
		return nil, err
	}
	check, err := stun.Build(
		stun.TransactionID,
		stun.BindingRequest,
		stun.NewUsername("probe:probe"),
		stun.NewShortTermIntegrity("turnable-probe-password"),
		stun.Fingerprint,
	)
	if err != nil {
		return nil, err
	}
	return []*stun.Message{bare, check}, nil
}

// exchange checks that a server answers any of the STUN requests over UDP
func (p *Prober) exchange(ctx context.Context, ip, port string, build func() ([]*stun.Message, error)) IPResult {
	res := IPResult{IP: ip}

	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		res.Error = "canceled"
		return res
	}

	reqs, err := build()
	if err != nil {
		res.Error = shortErr(err)
		return res
	}

	conn, err := net.Dial("udp4", net.JoinHostPort(ip, port))
	if err != nil {
		res.Error = shortErr(err)
		return res
	}
	defer conn.Close()

	start := time.Now()
	deadline := start.Add(p.timeout)
	interval := p.timeout / stunAttempts
	buf := make([]byte, 2048)
	for attempt := 0; attempt < stunAttempts; attempt++ {
		for _, req := range reqs {
			if _, err := conn.Write(req.Raw); err != nil {
				res.Error = shortErr(err)
				return res
			}
		}

		wait := start.Add(interval * time.Duration(attempt+1))
		if wait.After(deadline) {
			wait = deadline
		}
		conn.SetReadDeadline(wait)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					res.Error = "canceled"
					return res
				}
				if !isTimeoutErr(err) {
					res.Error = shortErr(err)
					return res
				}
				break
			}

			resp := &stun.Message{Raw: buf[:n]}
			if resp.Decode() != nil || !slices.ContainsFunc(reqs, func(req *stun.Message) bool {
				return req.TransactionID == resp.TransactionID
			}) {
				continue
			}

			res.Reachable = true
			res.PingMS = float64(time.Since(start).Microseconds()) / 1000
			var code stun.ErrorCodeAttribute
			if resp.Type.Class == stun.ClassErrorResponse && code.GetFrom(resp) == nil {
				res.Status = int(code.Code)
			}
			return res
		}
	}

	res.Error = "timeout"
	return res
}

// isTimeoutErr reports whether err is a network timeout
func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
