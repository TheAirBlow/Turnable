// Package probe checks which services are reachable under whitelists.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/shlex"
)

// userAgent is sent with every probe request so servers treat it like a regular browser
const userAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"

// whitelistedURLs are known to stay reachable under Russian mobile internet whitelists
var whitelistedURLs = []string{
	"https://yandex.ru/",
	"https://vk.com/",
	"https://www.gosuslugi.ru/",
}

// otherURLs are known to be blocked by Russian mobile internet whitelists
var otherURLs = []string{
	"https://www.google.com/",
	"https://www.cloudflare.com/",
	"https://github.com/",
}

// dialKey carries the IP a request must be dialed to, regardless of what its URL resolves to
type dialKey struct{}

// Service is a named group of URLs from the input file
type Service struct {
	Name string   // Service name
	URLs []string // URLs to probe
}

// IPResult is the outcome of a request sent to one address of a URL's host
type IPResult struct {
	IP        string  `json:"ip"`                // IPv4 address the request was sent to
	Reachable bool    `json:"reachable"`         // Whether any HTTP response came back
	PingMS    float64 `json:"ping_ms,omitempty"` // Time until response headers arrived
	Status    int     `json:"status,omitempty"`  // HTTP status code
	Error     string  `json:"error,omitempty"`   // Failure reason
}

// URLResult is the outcome of probing every IPv4 address of one URL
type URLResult struct {
	URL       string     `json:"url"`               // Probed URL
	Reachable bool       `json:"reachable"`         // Whether at least one address answered
	PingMS    float64    `json:"ping_ms,omitempty"` // Lowest ping among reachable addresses
	IPs       []IPResult `json:"ips"`               // Per-address results
	Error     string     `json:"error,omitempty"`   // Resolution or parsing failure
}

// ServiceResult is the outcome of probing every URL of one service
type ServiceResult struct {
	Name      string      `json:"name"`      // Service name
	Reachable bool        `json:"reachable"` // Whether at least one URL answered
	URLs      []URLResult `json:"urls"`      // Per-URL results
}

// Up returns how many URLs of the service are reachable
func (r ServiceResult) Up() int {
	n := 0
	for _, u := range r.URLs {
		if u.Reachable {
			n++
		}
	}
	return n
}

// WhitelistCheck holds the results of the whitelist detection probes
type WhitelistCheck struct {
	Whitelisted []URLResult // Known whitelisted URLs
	Other       []URLResult // Known non-whitelisted URLs
}

// AnyUp reports whether at least one of the results is reachable
func AnyUp(results []URLResult) bool {
	for _, r := range results {
		if r.Reachable {
			return true
		}
	}
	return false
}

// Prober sends probe requests with bounded concurrency
type Prober struct {
	client   *http.Client  // HTTP client dialing to forced addresses
	resolver *net.Resolver // IPv4 resolver
	timeout  time.Duration // Per-request and per-lookup timeout
	sem      chan struct{} // Limits requests in flight

	Progress func(done, total int) // Called after every URL Run checks, never concurrently
}

// New creates a prober with the given timeout and request concurrency
func New(timeout time.Duration, parallel int) *Prober {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DisableKeepAlives:     true,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if ip, ok := ctx.Value(dialKey{}).(string); ok {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				addr = net.JoinHostPort(ip, port)
			}
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}

	return &Prober{
		client: &http.Client{
			Transport:     transport,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		resolver: &net.Resolver{},
		timeout:  timeout,
		sem:      make(chan struct{}, parallel),
	}
}

// ParseFile reads services from lines of a name followed by URLs
func ParseFile(path string) ([]Service, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return Parse(f)
}

// Parse reads services from lines of a name followed by URLs
func Parse(r io.Reader) ([]Service, error) {
	var services []Service
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for line := 1; scanner.Scan(); line++ {
		text, _, _ := strings.Cut(scanner.Text(), "#")
		fields, err := shlex.Split(text)
		if err != nil {
			slog.Warn("skipping malformed line", "line", line, "error", err)
			continue
		}
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 {
			slog.Warn("skipping line without URLs", "line", line)
			continue
		}
		services = append(services, Service{Name: fields[0], URLs: fields[1:]})
	}

	return services, scanner.Err()
}

// CheckWhitelist probes known whitelisted URLs first, then known non-whitelisted ones
func (p *Prober) CheckWhitelist(ctx context.Context) WhitelistCheck {
	return WhitelistCheck{
		Whitelisted: p.probeAll(ctx, whitelistedURLs),
		Other:       p.probeAll(ctx, otherURLs),
	}
}

// probeAll probes the given URLs concurrently
func (p *Prober) probeAll(ctx context.Context, urls []string) []URLResult {
	results := make([]URLResult, len(urls))
	var wg sync.WaitGroup
	for i, raw := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = p.ProbeURL(ctx, raw)
		}()
	}
	wg.Wait()
	return results
}

// ProbeURL probes every IPv4 address of a target's host
func (p *Prober) ProbeURL(ctx context.Context, raw string) URLResult {
	if target, ok := strings.CutPrefix(raw, turnPrefix); ok {
		return p.probeSTUN(ctx, raw, target, turnDefaultPort, turnRequests)
	}
	if target, ok := strings.CutPrefix(raw, tcpPrefix); ok {
		return p.probeTCP(ctx, raw, target)
	}

	res := URLResult{URL: raw}

	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		res.Error = "invalid URL"
		return res
	}

	ips, err := p.resolve(ctx, u.Hostname())
	if err != nil {
		res.Error = shortErr(err)
		return res
	}

	p.probeIPs(&res, ips, func(ip string) IPResult {
		return p.probeIP(ctx, raw, ip)
	})
	return res
}

// probeIPs runs fn for every address concurrently and summarizes the outcome in res
func (p *Prober) probeIPs(res *URLResult, ips []string, fn func(ip string) IPResult) {
	res.IPs = make([]IPResult, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.IPs[i] = fn(ip)
		}()
	}
	wg.Wait()

	for _, r := range res.IPs {
		if r.Reachable && (!res.Reachable || r.PingMS < res.PingMS) {
			res.Reachable = true
			res.PingMS = r.PingMS
		}
	}
}

// resolve returns the sorted unique IPv4 addresses of a host
func (p *Prober) resolve(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return nil, errors.New("IPv6 is not supported")
		}
		return []string{ip.String()}, nil
	}

	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	addrs, err := p.resolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{}, len(addrs))
	ips := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		s := addr.String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			ips = append(ips, s)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IPv4 addresses for %s", host)
	}

	sort.Strings(ips)
	return ips, nil
}

// probeIP sends a GET request to a single address, honoring the concurrency limit
func (p *Prober) probeIP(ctx context.Context, raw, ip string) IPResult {
	res := IPResult{IP: ip}

	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		res.Error = "canceled"
		return res
	}

	req, err := http.NewRequestWithContext(context.WithValue(ctx, dialKey{}, ip), http.MethodGet, raw, nil)
	if err != nil {
		res.Error = shortErr(err)
		return res
	}
	req.Header.Set("User-Agent", userAgent)

	start := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		res.Error = shortErr(err)
		return res
	}
	elapsed := time.Since(start)
	resp.Body.Close()

	res.Reachable = true
	res.Status = resp.StatusCode
	res.PingMS = float64(elapsed.Microseconds()) / 1000
	return res
}

// shortErr reduces a request error to a short human-readable reason
func shortErr(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}

	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "no such host"
		}
		return "dns failure"
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Err.Error()
	}

	return err.Error()
}

// DetectWhitelists fails unless only known whitelisted hosts are reachable
func (p *Prober) DetectWhitelists(ctx context.Context) error {
	check := p.CheckWhitelist(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	switch {
	case AnyUp(check.Other):
		return errors.New("not under whitelists: non-whitelisted hosts are reachable, use force to probe anyway")
	case !AnyUp(check.Whitelisted):
		return errors.New("no connectivity: whitelisted hosts are unreachable, use force to probe anyway")
	}

	return nil
}

// Run probes every URL of every service with a pool of workers and calls done as each service completes
func (p *Prober) Run(ctx context.Context, services []Service, workers int, done func(ServiceResult)) {
	type task struct{ service, url int }
	type pending struct {
		results   []URLResult
		remaining int
	}

	state := make([]pending, len(services))
	total := 0
	for i, svc := range services {
		state[i] = pending{results: make([]URLResult, len(svc.URLs)), remaining: len(svc.URLs)}
		total += len(svc.URLs)
	}
	workers = max(min(workers, total), 1)

	var mu sync.Mutex
	checked := 0
	tasks := make(chan task)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range tasks {
				res := p.ProbeURL(ctx, services[t.service].URLs[t.url])
				if ctx.Err() != nil {
					continue
				}

				mu.Lock()
				st := &state[t.service]
				st.results[t.url] = res
				st.remaining--
				finished := st.remaining == 0
				checked++
				if p.Progress != nil {
					p.Progress(checked, total)
				}
				mu.Unlock()

				if finished {
					done(ServiceResult{Name: services[t.service].Name, Reachable: AnyUp(st.results), URLs: st.results})
				}
			}
		}()
	}

feed:
	for s, svc := range services {
		for u := range svc.URLs {
			select {
			case tasks <- task{s, u}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(tasks)
	wg.Wait()
}
