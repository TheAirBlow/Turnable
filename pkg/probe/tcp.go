package probe

import (
	"context"
	"net"
	"time"
)

// tcpPrefix is the URL prefix selecting a TCP connect probe
const tcpPrefix = "tcp:"

// probeTCP checks that a TCP connection can be established to every IPv4 address of a target
func (p *Prober) probeTCP(ctx context.Context, raw, target string) URLResult {
	res := URLResult{URL: raw}

	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		res.Error = "invalid target"
		return res
	}

	ips, err := p.resolve(ctx, host)
	if err != nil {
		res.Error = shortErr(err)
		return res
	}

	p.probeIPs(&res, ips, func(ip string) IPResult {
		return p.dialTCP(ctx, ip, port)
	})
	return res
}

// dialTCP opens and closes a TCP connection, honoring the concurrency limit
func (p *Prober) dialTCP(ctx context.Context, ip, port string) IPResult {
	res := IPResult{IP: ip}

	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		res.Error = "canceled"
		return res
	}

	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(ip, port))
	if err != nil {
		res.Error = shortErr(err)
		return res
	}
	conn.Close()

	res.Reachable = true
	res.PingMS = float64(time.Since(start).Microseconds()) / 1000
	return res
}
