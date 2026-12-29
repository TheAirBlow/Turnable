package vk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/platform/okcalls"
	"github.com/theairblow/turnable/pkg/platform/turn"
	http "github.com/useflyent/fhttp"
	"github.com/useflyent/fhttp/cookiejar"
)

// vkAuthFailedCode is the VK API error code for a rejected user authorization
const vkAuthFailedCode = 5

// cookieRefreshInterval is how stale an account's cookie chain may get before it is renewed
const cookieRefreshInterval = 24 * time.Hour

// vkCallsError stores an error returned by the VK calls backend
type vkCallsError struct {
	Code    int    // calls API error code
	Message string // error message
}

// Error formats the VK calls backend error
func (e *vkCallsError) Error() string {
	return fmt.Sprintf("vk calls error %d: %s", e.Code, e.Message)
}

// checkVKCallsError inspects a VK calls-API JSON response for an error envelope
func checkVKCallsError(resp map[string]any) error {
	if errMap, ok := resp["error"].(map[string]any); ok {
		code, _ := errMap["error_code"].(float64)
		message, _ := errMap["error_msg"].(string)
		return &vkCallsError{Code: int(code), Message: message}
	}
	if code, ok := resp["error_code"].(float64); ok {
		message, _ := resp["error_msg"].(string)
		return &vkCallsError{Code: int(code), Message: message}
	}
	return nil
}

// vkCallsSessionData stores the VK calls login payload
type vkCallsSessionData struct {
	Version       int    `json:"version"`                  // Session data format version
	DeviceID      string `json:"device_id,omitempty"`      // Device ID
	ClientVersion string `json:"client_version,omitempty"` // Client version
	ClientType    string `json:"client_type,omitempty"`    // Client type
	AuthToken     string `json:"auth_token,omitempty"`     // Call token, authenticates the session to the account
}

// vkStartedConversationInfo stores the conversation bootstrap payload returned by VK
type vkStartedConversationInfo struct {
	CallID     string   `json:"-"`        // Join link ID of the call
	Endpoint   string   `json:"endpoint"` // Signaling endpoint
	TurnServer struct { // TURN server credentials
		Urls     []string `json:"urls"`     // TURN server URLs
		Username string   `json:"username"` // TURN username
		Password string   `json:"password"` // TURN password
	} `json:"turnServer"`
}

// errDeadAccount marks failures no retry can fix, such as a dead "p" cookie
var errDeadAccount = errors.New("account is unusable")

// authorizeTimeout limits authorizing the call with a single account
const authorizeTimeout = 3 * time.Minute

// authorize starts a call on the first logged in account that works and stores its bootstrap payload on the handler
func (V *Handler) authorize(ctx context.Context) error {
	return V.eachAccount(ctx, 0, func(ctx context.Context, acct Account) error {
		sessionKey, err := V.callSession(ctx, acct)
		if err != nil {
			return err
		}

		info, err := V.startConversation(ctx, sessionKey)
		if err != nil {
			return fmt.Errorf("vk: start conversation: %w", classifyAccountError(err))
		}

		turnAddrs := normalizeTurnAddresses(info.TurnServer.Urls)
		turnInfos := make([]turn.Info, len(turnAddrs))
		for i, addr := range turnAddrs {
			turnInfos[i] = turn.Info{
				Address:  addr,
				Username: info.TurnServer.Username,
				Password: info.TurnServer.Password,
			}
		}

		V.mu.Lock()
		V.turnInfos = turnInfos
		V.mu.Unlock()
		V.logger().Info("vk account authorized", "account", acct.ID)
		return nil
	})
}

// eachAccount runs fn on the logged in accounts, starting from the given offset, until one succeeds.
// An account that fails for good is marked bad and skipped from then on, any other failure just moves on to the next one.
func (V *Handler) eachAccount(ctx context.Context, offset int, fn func(context.Context, Account) error) error {
	V.ensureInit()

	accounts, err := ListAccounts()
	if err != nil {
		return err
	}

	var usable []Account
	for _, acct := range accounts {
		if acct.Bad == "" {
			usable = append(usable, acct)
		}
	}
	if len(usable) == 0 {
		if len(accounts) > 0 {
			return fmt.Errorf("vk: all %d logged in accounts are marked bad, see 'turnable platform vk accounts' and 'turnable platform vk login'", len(accounts))
		}
		return errors.New("vk: no accounts logged in, see 'turnable platform vk login'")
	}

	var errs []error
	for i := range usable {
		acct := usable[(offset+i)%len(usable)]
		attemptCtx, cancel := context.WithTimeout(ctx, authorizeTimeout)
		err := fn(attemptCtx, acct)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if errors.Is(err, errDeadAccount) {
			if markErr := MarkAccountBad(acct.ID, err.Error()); markErr != nil {
				V.logger().Warn("vk failed to mark account bad", "account", acct.ID, "error", markErr)
			}
			V.logger().Warn("vk account marked bad, trying the next one", "account", acct.ID, "error", err)
		} else {
			V.logger().Warn("vk account failed, trying the next one", "account", acct.ID, "error", err)
		}
		errs = append(errs, fmt.Errorf("account %s: %w", acct.ID, err))
	}
	return errors.Join(errs...)
}

// callSession refreshes the account if needed, logs it into the calls backend and returns the session key
func (V *Handler) callSession(ctx context.Context, acct Account) (string, error) {
	refresh := func() error {
		if err := V.refreshAccount(ctx, &acct); err != nil {
			return fmt.Errorf("vk: refresh account %s: %w", acct.ID, err)
		}
		if err := UpsertAccount(acct); err != nil {
			V.logger().Warn("vk failed to persist refreshed account", "account", acct.ID, "error", err)
		}
		return nil
	}

	refreshed := acct.Stale(cookieRefreshInterval)
	if refreshed {
		if err := refresh(); err != nil {
			return "", err
		}
	}

	accessToken, _, err := V.webToken(ctx, acct)
	if errors.Is(err, errDeadAccount) && !refreshed {
		// the cached remixsid may have lapsed while the "p" cookie is still good
		if err = refresh(); err != nil {
			return "", err
		}
		accessToken, _, err = V.webToken(ctx, acct)
	}
	if err != nil {
		return "", fmt.Errorf("vk: access token: %w", err)
	}

	callToken, err := V.callToken(ctx, accessToken)
	if err != nil {
		return "", fmt.Errorf("vk: call token: %w", classifyAccountError(err))
	}

	sessionKey, err := V.sessionLogin(ctx, callToken)
	if err != nil {
		return "", fmt.Errorf("vk: session login: %w", classifyAccountError(err))
	}
	return sessionKey, nil
}

// classifyAccountError marks VK's "user authorization failed" API error as the account's own, permanent fault
func classifyAccountError(err error) error {
	var callsErr *vkCallsError
	if errors.As(err, &callsErr) && callsErr.Code == vkAuthFailedCode {
		return fmt.Errorf("%w: %w", errDeadAccount, err)
	}
	return err
}

// refreshAccount renews an account's remixsid cookie from its persistent "p" cookie
func (V *Handler) refreshAccount(ctx context.Context, acct *Account) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}

	loginURL, _ := url.Parse(vkLoginEndpoint)
	jar.SetCookies(loginURL, []*http.Cookie{{Name: "p", Value: acct.Cookie, Domain: "login.vk.ru"}})

	client := &http.Client{Transport: V.httpClient.Transport, Jar: jar, Timeout: 30 * time.Second}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vkLoginEndpoint+"/?ip_h=&lrt=&role=fast_return&to=L2ZlZWQ", nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", V.browserProfile().UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()

	vkURL, _ := url.Parse("https://vk.ru/")
	remixsid := ""
	for _, c := range jar.Cookies(vkURL) {
		if c.Name == "remixsid" {
			remixsid = c.Value
		}
	}
	if remixsid == "" {
		return fmt.Errorf("%w: cookie did not renew a session, it may have expired", errDeadAccount)
	}

	acct.RemixSID = remixsid
	acct.LastRefresh = time.Now().Unix()
	acct.Bad = ""
	return nil
}

// webToken exchanges an account's cookies for a short-lived VK API access token and its user ID
func (V *Handler) webToken(ctx context.Context, acct Account) (string, string, error) {
	cookie := "p=" + acct.Cookie + "; remixsid=" + acct.RemixSID

	resp, err := V.postVKForm(ctx, vkLoginEndpoint+"/?act=web_token", common.NewValues(
		"version", "1",
		"app_id", vkClientID,
	), map[string]string{"Cookie": cookie})
	if err != nil {
		return "", "", err
	}

	token, ok := common.NestedString(resp, "data", "access_token")
	if !ok || token == "" {
		return "", "", fmt.Errorf("%w: field data.access_token is missing, the account's cookies likely expired", errDeadAccount)
	}
	userID, _ := common.NestedString(resp, "data", "user_id")
	return token, userID, nil
}

// callToken exchanges a VK API access token for a VK calls auth token
func (V *Handler) callToken(ctx context.Context, accessToken string) (string, error) {
	resp, err := V.postVKForm(ctx, vkAPIEndpoint+"/messages.getCallToken?v="+vkAPIVersion+"&client_id="+vkClientID, common.NewValues(
		"env", "production",
		"access_token", accessToken,
	), nil)
	if err != nil {
		return "", err
	}
	if err := checkVKCallsError(resp); err != nil {
		return "", err
	}

	token, ok := common.NestedString(resp, "response", "token")
	if !ok || token == "" {
		return "", errors.New("field response.token is missing")
	}
	return token, nil
}

// sessionLogin creates an authenticated VK calls session from a call token
func (V *Handler) sessionLogin(ctx context.Context, callToken string) (string, error) {
	sessionData := vkCallsSessionData{
		Version:       3,
		DeviceID:      uuid.NewString(),
		ClientVersion: vkCallsClientVer,
		ClientType:    "SDK_JS",
		AuthToken:     callToken,
	}
	sessionDataJSON, err := json.Marshal(sessionData)
	if err != nil {
		return "", err
	}

	resp, err := V.postVKForm(ctx, vkCallsEndpoint, common.NewValues(
		"method", "auth.anonymLogin",
		"format", "JSON",
		"application_key", vkCallsAppKey,
		"session_data", string(sessionDataJSON),
	), map[string]string{
		"Origin":  "https://vk.ru",
		"Referer": "https://vk.ru/",
	})
	if err != nil {
		return "", err
	}
	if err := checkVKCallsError(resp); err != nil {
		return "", err
	}

	sessionKey, ok := resp["session_key"].(string)
	if !ok || sessionKey == "" {
		return "", fmt.Errorf("unexpected session login response: %v", resp)
	}
	return sessionKey, nil
}

// startConversation creates a new call with a join link and returns the signaling bootstrap payload
func (V *Handler) startConversation(ctx context.Context, sessionKey string) (vkStartedConversationInfo, error) {
	conversationID := uuid.NewString()
	payload, err := json.Marshal(map[string]any{
		"is_video":          false,
		"with_join_link":    true,
		"join_by_link":      true,
		"community_user_id": 0,
		"caller_app_id":     json.Number(vkClientID),
	})
	if err != nil {
		return vkStartedConversationInfo{}, err
	}

	resp, err := V.postVKForm(ctx, vkCallsEndpoint, common.NewValues(
		"method", "vchat.startConversation",
		"format", "JSON",
		"application_key", vkCallsAppKey,
		"conversationId", conversationID,
		"isVideo", "false",
		"protocolVersion", "5",
		"createJoinLink", "true",
		"payload", string(payload),
		"onlyAdminCanShareMovie", "false",
		"externalIds", "",
		"session_key", sessionKey,
	), map[string]string{
		"Origin":  "https://vk.ru",
		"Referer": "https://vk.ru/",
	})
	if err != nil {
		return vkStartedConversationInfo{}, err
	}
	if err := checkVKCallsError(resp); err != nil {
		return vkStartedConversationInfo{}, err
	}

	return parseStartedConversation(resp)
}

// parseStartedConversation parses the VK conversation bootstrap payload
func parseStartedConversation(raw map[string]any) (vkStartedConversationInfo, error) {
	payload := raw
	if inner, ok := raw["response"].(map[string]any); ok {
		payload = inner
	}

	var out vkStartedConversationInfo
	out.Endpoint = common.StringifyAny(payload["endpoint"])
	out.CallID = okcalls.LinkID(common.FirstNonEmpty(
		common.StringifyAny(payload["join_link"]),
		common.StringifyAny(payload["joinLink"]),
	))

	turnRaw, ok := payload["turn_server"].(map[string]any)
	if !ok {
		turnRaw, _ = payload["turnServer"].(map[string]any)
	}

	if ok && turnRaw != nil {
		out.TurnServer.Username = common.StringifyAny(turnRaw["username"])
		out.TurnServer.Password = common.FirstNonEmpty(
			common.StringifyAny(turnRaw["password"]),
			common.StringifyAny(turnRaw["credential"]),
		)
		out.TurnServer.Urls = common.StringSliceAny(turnRaw["urls"])
	}

	return out, nil
}

// normalizeTurnAddresses trims and deduplicates TURN addresses from VK payloads
func normalizeTurnAddresses(urls []string) []string {
	if len(urls) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(urls))
	out := make([]string, 0, len(urls))
	for _, raw := range urls {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		addr = strings.Split(addr, "?")[0]
		addr = strings.TrimPrefix(addr, "turn:")
		addr = strings.TrimPrefix(addr, "turns:")
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}
