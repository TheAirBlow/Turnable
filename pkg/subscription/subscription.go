// Package subscription fetches and parses subscriptions, the lists of turnable:// connections a control panel serves.
package subscription

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config"
	"github.com/theairblow/turnable/pkg/version"
)

const (
	maxBody      = 4 << 20          // Upper bound for a subscription response
	fetchTimeout = 30 * time.Second // Time one fetch may take
)

// Mode says which Turnable component fetches a subscription, it is part of the User-Agent
type Mode string

const (
	ModeCLI     Mode = "cli"     // Command line client
	ModeService Mode = "service" // Service mode
)

// Info is everything a subscription server says besides the connections
type Info struct {
	URL            string            `json:"url,omitempty"`             // Subscription URL
	Title          string            `json:"title,omitempty"`           // Profile-Title
	Announce       string            `json:"announce,omitempty"`        // Announce
	SupportURL     string            `json:"support_url,omitempty"`     // Support-Url
	WebPageURL     string            `json:"web_page_url,omitempty"`    // Profile-Web-Page-Url
	Filename       string            `json:"filename,omitempty"`        // Name from Content-Disposition
	Upload         int64             `json:"upload,omitempty"`          // Bytes uploaded, from Subscription-Userinfo
	Download       int64             `json:"download,omitempty"`        // Bytes downloaded, from Subscription-Userinfo
	Total          int64             `json:"total,omitempty"`           // Byte quota, 0 means unlimited
	Expire         int64             `json:"expire,omitempty"`          // Unix expiry, 0 means never
	UpdateInterval time.Duration     `json:"update_interval,omitempty"` // Profile-Update-Interval, the refresh rate the server asks for
	Routing        string            `json:"routing,omitempty"`         // Routing, a client routing profile link
	Headers        map[string]string `json:"headers,omitempty"`         // Every other response header, lowercase names
	FetchedAt      time.Time         `json:"fetched_at,omitempty"`      // When the subscription was fetched
}

// Used returns the bytes uploaded and downloaded together
func (i Info) Used() int64 {
	return i.Upload + i.Download
}

// Option is one connection offered by a subscription
type Option struct {
	Name string // Display name, empty when the config has none
	URL  string // turnable:// URL
}

// Subscription is a fetched subscription
type Subscription struct {
	Info
	Options []Option // Connections in the order the server listed them
}

// ignoredHeaders are transport headers that say nothing about the subscription
var ignoredHeaders = map[string]bool{
	"Accept-Ranges": true, "Cache-Control": true, "Connection": true, "Content-Length": true, "Content-Type": true,
	"Date": true, "Etag": true, "Expires": true, "Keep-Alive": true, "Last-Modified": true, "Server": true,
	"Set-Cookie": true, "Transfer-Encoding": true, "Vary": true, "Via": true,
}

// namedHeaders are the headers Info holds in its own fields
var namedHeaders = map[string]bool{
	"Profile-Title": true, "Announce": true, "Support-Url": true, "Profile-Web-Page-Url": true,
	"Content-Disposition": true, "Subscription-Userinfo": true, "Profile-Update-Interval": true, "Routing": true,
}

// UserAgent returns the User-Agent subscriptions are fetched with
func UserAgent(mode Mode) string {
	return "Turnable/" + version.String() + " (" + string(mode) + ")"
}

// IsURL reports whether raw is a single HTTP or HTTPS URL
func IsURL(raw []byte) bool {
	s := strings.TrimSpace(string(raw))
	if strings.ContainsAny(s, "\r\n") {
		return false
	}

	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// Fetch downloads and parses the subscription at rawURL
func Fetch(ctx context.Context, rawURL string, mode Mode) (*Subscription, error) {
	rawURL = strings.TrimSpace(rawURL)
	if _, err := url.Parse(rawURL); err != nil {
		return nil, fmt.Errorf("invalid subscription URL: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid subscription URL: %w", err)
	}
	// Panels serve turnable:// links only to user agents they recognize as Turnable
	req.Header.Set("User-Agent", UserAgent(mode))

	client := &http.Client{Transport: &http.Transport{
		Proxy:                 common.HTTPProxy,
		DialContext:           common.ResolverDialContext(),
		TLSClientConfig:       common.ProxyTLSConfig(),
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}}
	defer client.CloseIdleConnections()

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch subscription: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch subscription: %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read subscription: %w", err)
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("subscription is larger than %d bytes", maxBody)
	}

	sub := &Subscription{Info: parseHeaders(rawURL, resp.Header)}
	sub.Options = parseOptions(body)
	if len(sub.Options) == 0 {
		return nil, fmt.Errorf("subscription has no turnable:// connections")
	}

	return sub, nil
}

// Find returns the option called name, preferring the one at index when several share the name.
// An option without a name is found by its index alone, a named one that is gone is not replaced by another.
func (s *Subscription) Find(name string, index int) (Option, int, bool) {
	if name != "" {
		first := -1
		for i, opt := range s.Options {
			switch {
			case opt.Name != name:
			case i == index:
				return opt, i, true
			case first < 0:
				first = i
			}
		}
		if first >= 0 {
			return s.Options[first], first, true
		}
		return Option{}, 0, false
	}

	if index >= 0 && index < len(s.Options) {
		return s.Options[index], index, true
	}
	return Option{}, 0, false
}

// parseHeaders reads the subscription metadata out of the response headers
func parseHeaders(rawURL string, h http.Header) Info {
	info := Info{
		URL:        rawURL,
		Title:      decodeHeader(h.Get("Profile-Title")),
		Announce:   decodeHeader(h.Get("Announce")),
		SupportURL: h.Get("Support-Url"),
		WebPageURL: h.Get("Profile-Web-Page-Url"),
		Routing:    h.Get("Routing"),
		FetchedAt:  time.Now(),
	}

	if _, params, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil {
		if name, err := url.PathUnescape(params["filename"]); err == nil {
			info.Filename = name
		}
	}

	if hours, err := strconv.ParseFloat(strings.TrimSpace(h.Get("Profile-Update-Interval")), 64); err == nil && hours > 0 {
		info.UpdateInterval = time.Duration(hours * float64(time.Hour))
	}

	parseUserInfo(&info, h.Get("Subscription-Userinfo"))

	for name, values := range h {
		name = http.CanonicalHeaderKey(name)
		if ignoredHeaders[name] || namedHeaders[name] || len(values) == 0 {
			continue
		}
		if info.Headers == nil {
			info.Headers = map[string]string{}
		}
		info.Headers[strings.ToLower(name)] = strings.Join(values, ", ")
	}

	return info
}

// parseUserInfo reads a "upload=1; download=2; total=3; expire=4" Subscription-Userinfo header
func parseUserInfo(info *Info, v string) {
	for _, part := range strings.Split(v, ";") {
		key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}

		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		if err != nil {
			continue
		}

		switch strings.TrimSpace(key) {
		case "upload":
			info.Upload = n
		case "download":
			info.Download = n
		case "total":
			info.Total = n
		case "expire":
			info.Expire = n
		}
	}
}

// parseOptions reads the turnable:// lines of a plain or base64 subscription body
func parseOptions(body []byte) []Option {
	text := strings.TrimSpace(string(body))
	if !strings.Contains(text, "://") {
		if dec, err := base64.StdEncoding.DecodeString(text); err == nil {
			text = string(dec)
		}
	}

	var options []Option
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "turnable://") {
			continue
		}

		name := ""
		if cfg, err := config.ParseClientConfig([]byte(line)); err == nil {
			name = cfg.Name
		}
		options = append(options, Option{Name: name, URL: line})
	}

	return options
}

// decodeHeader decodes a "base64:"-prefixed header value
func decodeHeader(v string) string {
	if enc, ok := strings.CutPrefix(v, "base64:"); ok {
		if dec, err := base64.StdEncoding.DecodeString(enc); err == nil {
			return string(dec)
		}
	}

	return v
}
