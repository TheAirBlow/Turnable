package vkteams

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/platform/turn"
)

const (
	apiEndpoint     = "https://u.myteam.vmailru.net/api/v149/" // VK Teams API endpoint
	callsEndpoint   = "https://calls.okcdn.ru/fb.do"           // VK calls backend endpoint
	callsAppKey     = "CIAPPDKGDIHBABABA"                      // VK Teams calls application key
	userAgent       = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
	protocolVersion = 6       // calls protocol version of the VK Teams web client
	maxBodySize     = 1 << 20 // largest accepted API response
	guestFileMode   = 0o600   // permission of vkteams.json, it holds a guest's token
)

// guest is a VK Teams guest identity, reused so every call does not mint a new one
type guest struct {
	Device string `json:"device"` // Device ID
	Token  string `json:"token"`  // Guest auth token
	SN     string `json:"sn"`     // Guest user SN
}

// guestStore guards reads and writes of vkteams.json
var guestStore sync.Mutex

// guestPath returns the vkteams.json path inside the data directory, empty when none is set
func guestPath() string {
	if dir := common.DataDir(); dir != "" {
		return filepath.Join(dir, "vkteams.json")
	}
	return ""
}

// loadGuest reads the saved guest, nil when there is none
func loadGuest() *guest {
	guestStore.Lock()
	defer guestStore.Unlock()

	path := guestPath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var g guest
	if json.Unmarshal(data, &g) != nil || g.Token == "" || g.SN == "" || g.Device == "" {
		return nil
	}
	return &g
}

// saveGuest persists the guest, or removes it when nil
func saveGuest(g *guest) error {
	guestStore.Lock()
	defer guestStore.Unlock()

	path := guestPath()
	if path == "" {
		return nil
	}
	if g == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, guestFileMode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// apiError is an error reported by the VK Teams or calls backends
type apiError struct {
	Stage string // request stage that failed
	Code  string // error code or HTTP status
}

// Error formats the backend error
func (e *apiError) Error() string {
	return fmt.Sprintf("vkteams: %s failed with %s", e.Stage, e.Code)
}

// client is the HTTP client for VK Teams, redirects are refused so tokens never leave the fixed endpoints
var client = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		Proxy:                 common.HTTPProxy,
		DialContext:           common.ResolverDialContext(),
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       common.ProxyTLSConfig(),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// post sends a request and returns the decoded JSON object
func post(ctx context.Context, stage, target, contentType string, body []byte, aim string) (map[string]json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", "https://myteam.mail.ru")
	req.Header.Set("Referer", "https://myteam.mail.ru/")
	req.Header.Set("User-Agent", userAgent)
	if aim != "" {
		req.Header.Set("X-Teams-Aimsid", aim)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vkteams: %s: %w", stage, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &apiError{stage, "HTTP " + strconv.Itoa(resp.StatusCode)}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize+1))
	if err != nil || len(raw) > maxBodySize {
		return nil, &apiError{stage, "bad response"}
	}

	var out map[string]json.RawMessage
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return nil, &apiError{stage, "bad response"}
	}
	if err := responseError(stage, out); err != nil {
		return nil, err
	}
	return out, nil
}

// responseError inspects the envelopes of both backends for an error code
func responseError(stage string, result map[string]json.RawMessage) error {
	if code := number(result, "error_code"); code != 0 {
		return &apiError{stage, "API_" + strconv.Itoa(code)}
	}

	response := object(result, "response")
	// RAPI reports success as status.code 20000, WIM as statusCode 200
	for _, status := range []struct{ code, success int }{
		{number(object(result, "status"), "code"), 20000},
		{number(response, "statusCode"), 200},
		{number(object(response, "status"), "code"), 200},
	} {
		if status.code != 0 && status.code != status.success {
			return &apiError{stage, "API_" + strconv.Itoa(status.code)}
		}
	}
	return nil
}

// object returns a nested JSON object, nil when absent
func object(value map[string]json.RawMessage, key string) map[string]json.RawMessage {
	var out map[string]json.RawMessage
	_ = json.Unmarshal(value[key], &out)
	return out
}

// str returns a JSON string field, empty when absent
func str(value map[string]json.RawMessage, key string) string {
	var out string
	_ = json.Unmarshal(value[key], &out)
	return out
}

// number returns a JSON integer field, zero when absent
func number(value map[string]json.RawMessage, key string) int {
	var out int
	_ = json.Unmarshal(value[key], &out)
	return out
}

// jsonPost sends a JSON request to the VK Teams API
func jsonPost(ctx context.Context, stage, path string, value any, aim string) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return post(ctx, stage, apiEndpoint+path, "application/json", raw, aim)
}

// formPost sends a form request to target
func formPost(ctx context.Context, stage, target string, form url.Values) (map[string]json.RawMessage, error) {
	return post(ctx, stage, target, "application/x-www-form-urlencoded", []byte(form.Encode()), "")
}

// newGuest registers a fresh guest identity
func newGuest(ctx context.Context) (*guest, error) {
	r, err := jsonPost(ctx, "guest", "rapi/auth/guest", map[string]any{
		"reqId":  uuid.NewString(),
		"params": map[string]any{"name": "Guest", "scopes": []string{"calls/probe"}},
	}, "")
	if err != nil {
		return nil, err
	}

	results := object(r, "results")
	g := &guest{Device: uuid.NewString(), Token: str(results, "token"), SN: str(results, "sn")}
	if g.Token == "" || g.SN == "" {
		return nil, &apiError{"guest", "bad response"}
	}
	return g, nil
}

// guestCall authorizes as a guest, starts a call and returns its TURN servers
func (H *Handler) guestCall(ctx context.Context) ([]turn.Info, error) {
	var infos []turn.Info
	err := H.withSession(ctx, func(callToken, sessionKey string) error {
		r, err := startConversation(ctx, callToken, sessionKey)
		if err != nil {
			return err
		}
		infos, err = parseTURN(r)
		return err
	})
	return infos, err
}

// withSession authorizes as a guest and runs fn with the call token and the calls session key
func (H *Handler) withSession(ctx context.Context, fn func(callToken, sessionKey string) error) error {
	g := loadGuest()
	fresh := g == nil
	if fresh {
		var err error
		if g, err = newGuest(ctx); err != nil {
			return err
		}
		if err := saveGuest(g); err != nil {
			H.logger().Warn("vkteams failed to persist guest", "error", err)
		}
		H.logger().Info("vkteams guest created")
	}

	callToken, sessionKey, err := login(ctx, g)
	var failure *apiError
	if err != nil && !fresh && errors.As(err, &failure) {
		// The saved guest was rejected, so replace it once
		H.logger().Warn("vkteams saved guest rejected, creating a new one", "error", err)
		_ = saveGuest(nil)
		if g, err = newGuest(ctx); err != nil {
			return err
		}
		if err := saveGuest(g); err != nil {
			H.logger().Warn("vkteams failed to persist guest", "error", err)
		}
		callToken, sessionKey, err = login(ctx, g)
	}
	if err != nil {
		return err
	}
	return fn(callToken, sessionKey)
}

// login opens a session for the guest and logs it into the calls backend
func login(ctx context.Context, g *guest) (callToken, sessionKey string, err error) {
	r, err := formPost(ctx, "session", apiEndpoint+"wim/aim/startSession", url.Values{
		"ts":             {strconv.FormatInt(time.Now().Unix(), 10)},
		"a":              {g.Token},
		"userSn":         {g.SN},
		"k":              {"ic1zmlWFTdkiTnkL"},
		"view":           {"online"},
		"clientName":     {"webVKTeams"},
		"language":       {"en-US"},
		"deviceId":       {g.Device},
		"sessionTimeout": {"2592000"},
		"assertCaps":     {"094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"},
		"events":         {"myInfo,presence,webrtcMsg"},
	})
	if err != nil {
		return "", "", err
	}
	aim := str(object(object(r, "response"), "data"), "aimsid")
	if aim == "" {
		return "", "", &apiError{"session", "bad response"}
	}

	r, err = jsonPost(ctx, "token", "rapi/okcalls/getAuthToken", map[string]any{"reqId": uuid.NewString(), "aimsid": aim}, aim)
	if err != nil {
		return "", "", err
	}
	callToken = str(object(r, "results"), "token")
	if callToken == "" {
		return "", "", &apiError{"token", "bad response"}
	}

	sessionData, err := json.Marshal(map[string]any{
		"version":        3,
		"device_id":      g.Device,
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
	})
	if err != nil {
		return "", "", err
	}
	r, err = formPost(ctx, "login", callsEndpoint, url.Values{
		"method":          {"auth.anonymLogin"},
		"application_key": {callsAppKey},
		"format":          {"JSON"},
		"session_data":    {string(sessionData)},
	})
	if err != nil {
		return "", "", err
	}
	sessionKey = str(r, "session_key")
	if sessionKey == "" {
		return "", "", &apiError{"login", "bad response"}
	}
	return callToken, sessionKey, nil
}

// startConversation starts a call with a join link
func startConversation(ctx context.Context, callToken, sessionKey string) (map[string]json.RawMessage, error) {
	return formPost(ctx, "call", callsEndpoint, url.Values{
		"method":          {"vchat.startConversation"},
		"application_key": {callsAppKey},
		"format":          {"JSON"},
		"session_key":     {sessionKey},
		"anonymToken":     {callToken},
		"conversationId":  {uuid.NewString()},
		"isVideo":         {"false"},
		"protocolVersion": {strconv.Itoa(protocolVersion)},
		"createJoinLink":  {"true"},
	})
}

// parseTURN extracts the TURN servers from a startConversation response
func parseTURN(r map[string]json.RawMessage) ([]turn.Info, error) {
	t := object(r, "turn_server")
	user := str(t, "username")
	password := str(t, "credential")
	var urls []string
	_ = json.Unmarshal(t["urls"], &urls)

	if user == "" || password == "" {
		return nil, &apiError{"turn", "bad response"}
	}

	seen := make(map[string]bool, len(urls))
	var infos []turn.Info
	for _, raw := range urls {
		addr := strings.TrimSpace(strings.Split(raw, "?")[0])
		addr = strings.TrimPrefix(strings.TrimPrefix(addr, "turn:"), "turns:")
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		infos = append(infos, turn.Info{Address: addr, Username: user, Password: password})
	}
	if len(infos) == 0 {
		return nil, errors.New("vkteams: call returned no turn servers")
	}
	return infos, nil
}
