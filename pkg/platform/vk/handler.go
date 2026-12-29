// Package vk connects through VK calls.
package vk

import (
	"log/slog"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/platform/turn"
	http "github.com/useflyent/fhttp"
)

const (
	vkAPIEndpoint    = "https://api.vk.ru/method"     // VK API endpoint
	vkLoginEndpoint  = "https://login.vk.ru"          // VK login endpoint
	vkCallsEndpoint  = "https://calls.okcdn.ru/fb.do" // VK calls backend endpoint
	vkClientID       = "6287487"                      // VK OAuth client ID
	vkAPIVersion     = "5.291"                        // VK API version used by this client
	vkCallsAppKey    = "CGMMEJLGDIHBABABA"            // VK calls application key
	vkCallsClientVer = "1.1"                          // VK calls client version
)

// Handler manages VK authorization and hands out peers
type Handler struct {
	once sync.Once    // guards one-time setup
	mu   sync.RWMutex // protects the data fields

	log        *slog.Logger          // logger, the default one when unset
	httpClient *http.Client          // HTTP client with the browser profile
	profile    common.BrowserProfile // browser fingerprint to imitate

	section   Section      // configured vk section
	turnInfos []turn.Info  // TURN servers handed out for the call
	accounts  atomic.Int64 // calls opened so far, rotates which account the next one uses
}

// SetLogger changes the slog logger instance
func (V *Handler) SetLogger(log *slog.Logger) {
	V.log = log
}

// logger returns the configured logger or the default one
func (V *Handler) logger() *slog.Logger {
	if V.log == nil {
		return slog.Default()
	}
	return V.log
}

// ID returns the unique ID of this handler
func (V *Handler) ID() string {
	return "vk"
}

// ensureInit lazily initializes handler internals exactly once
func (V *Handler) ensureInit() {
	V.once.Do(func() {
		V.httpClient = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				Proxy:                 func(r *http.Request) (*url.URL, error) { return common.ProxyFor(r.URL) },
				DialContext:           common.ResolverDialContext(),
				TLSClientConfig:       common.ProxyTLSConfig(),
				ForceAttemptHTTP2:     true,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 20 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				MaxIdleConns:          32,
				MaxIdleConnsPerHost:   8,
				IdleConnTimeout:       90 * time.Second,
				DisableCompression:    false,
			},
		}

		V.profile = common.RandomBrowserProfile()
		V.logger().Debug("vk browser profile", "user_agent", V.profile.UserAgent, "sec_ch_ua", V.profile.SecChUa, "sec_ch_ua_platform", V.profile.SecChUaPlatform, "sec_ch_ua_mobile", V.profile.SecChUaMobile)

	})
}

// browserProfile returns the browser fingerprint currently imitated
func (V *Handler) browserProfile() common.BrowserProfile {
	V.mu.RLock()
	defer V.mu.RUnlock()
	return V.profile
}
