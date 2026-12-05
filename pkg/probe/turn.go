package probe

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/pion/stun/v3"
)

const (
	turnPrefix       = "turn:" // URL prefix selecting a TURN server probe
	turnDefaultPort  = "3478"  // Port used when a TURN target has none
	turnAttempts     = 3       // Allocate requests sent before giving up
	udpTransportCode = 17      // REQUESTED-TRANSPORT protocol number for UDP
)

// probeTURN sends an unauthenticated Allocate request to every IPv4 address of a TURN target
func (p *Prober) probeTURN(ctx context.Context, raw, target string) URLResult {
	res := URLResult{URL: raw}

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, turnDefaultPort
	}
	if host == "" {
		res.Error = "invalid TURN target"
		return res
	}

	ips, err := p.resolve(ctx, host)
	if err != nil {
		res.Error = shortErr(err)
		return res
	}

	p.probeIPs(&res, ips, func(ip string) IPResult {
		return p.allocate(ctx, ip, port)
	})
	return res
}

// allocate checks that a TURN server answers an Allocate request over UDP
func (p *Prober) allocate(ctx context.Context, ip, port string) IPResult {
	res := IPResult{IP: ip}

	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		res.Error = "canceled"
		return res
	}

	req, err := stun.Build(
		stun.TransactionID,
		stun.NewType(stun.MethodAllocate, stun.ClassRequest),
	)
	if err != nil {
		res.Error = shortErr(err)
		return res
	}
	req.Add(stun.AttrRequestedTransport, []byte{udpTransportCode, 0, 0, 0})

	conn, err := net.Dial("udp4", net.JoinHostPort(ip, port))
	if err != nil {
		res.Error = shortErr(err)
		return res
	}
	defer conn.Close()

	start := time.Now()
	deadline := start.Add(p.timeout)
	interval := p.timeout / turnAttempts
	buf := make([]byte, 2048)
	for attempt := 0; attempt < turnAttempts; attempt++ {
		if _, err := conn.Write(req.Raw); err != nil {
			res.Error = shortErr(err)
			return res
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
			if resp.Decode() != nil || resp.TransactionID != req.TransactionID {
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
