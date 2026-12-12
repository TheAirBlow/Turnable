package vk

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/theairblow/turnable/pkg/flags"
	http "github.com/useflyent/fhttp"
)

// fakeVK answers the VK endpoints, treating the "p" cookie value as the account's behavior
type fakeVK struct {
	mu    sync.Mutex
	calls map[string]int // refresh attempts by "p" cookie
}

// RoundTrip serves the handful of VK requests an authorization makes
func (f *fakeVK) RoundTrip(req *http.Request) (*http.Response, error) {
	reply := func(body string, headers http.Header) (*http.Response, error) {
		if headers == nil {
			headers = http.Header{}
		}
		return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	}

	switch {
	case req.URL.Host == "login.vk.ru" && req.Method == http.MethodGet:
		p := cookieOf(req, "p")
		f.mu.Lock()
		f.calls[p]++
		f.mu.Unlock()
		if p == "dead" {
			return reply("", nil)
		}
		return reply("", http.Header{"Set-Cookie": {"remixsid=sid-" + p + "; Domain=vk.ru; Path=/"}})
	case req.URL.Host == "login.vk.ru":
		return reply(`{"data":{"access_token":"`+cookieOf(req, "p")+`","user_id":"1"}}`, nil)
	case req.URL.Host == "api.vk.ru":
		body, _ := io.ReadAll(req.Body)
		if strings.Contains(string(body), "access_token=flaky") {
			return nil, errors.New("connection reset")
		}
		return reply(`{"response":{"token":"call-token"}}`, nil)
	default:
		body, _ := io.ReadAll(req.Body)
		if strings.Contains(string(body), "startConversation") {
			return reply(`{"endpoint":"wss://e","turn_server":{"username":"u","credential":"c","urls":["turn:1.2.3.4:3478"]}}`, nil)
		}
		return reply(`{"session_key":"sk"}`, nil)
	}
}

// cookieOf returns a request cookie header's value for name
func cookieOf(req *http.Request, name string) string {
	for _, part := range strings.Split(req.Header.Get("Cookie"), ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k == name {
			return v
		}
	}
	return ""
}

// TestAuthorizeFailsOverAccounts checks dead accounts are marked bad and skipped, transient failures are not
func TestAuthorizeFailsOverAccounts(t *testing.T) {
	if err := flags.Set("data_path", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Account{{ID: "1", Cookie: "dead"}, {ID: "2", Cookie: "flaky"}, {ID: "3", Cookie: "good"}} {
		if err := UpsertAccount(a); err != nil {
			t.Fatal(err)
		}
	}

	fake := &fakeVK{calls: map[string]int{}}
	h := &Handler{}
	h.ensureInit()
	h.httpClient.Transport = fake

	if err := h.authorize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.turnInfos) != 1 || h.turnInfos[0].Address != "1.2.3.4:3478" {
		t.Fatalf("turn infos %+v", h.turnInfos)
	}

	accounts, _ := ListAccounts()
	if accounts[0].Bad == "" {
		t.Fatal("dead account was not marked bad")
	}
	if accounts[1].Bad != "" || accounts[2].Bad != "" {
		t.Fatalf("healthy accounts marked bad: %+v", accounts)
	}

	// The bad account is not tried again
	if err := h.authorize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fake.calls["dead"] != 1 {
		t.Fatalf("dead account tried %d times", fake.calls["dead"])
	}
}

// TestAuthorizeAllBad checks the error when no usable account remains
func TestAuthorizeAllBad(t *testing.T) {
	if err := flags.Set("data_path", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := UpsertAccount(Account{ID: "1", Cookie: "dead", Bad: "dead"}); err != nil {
		t.Fatal(err)
	}

	h := &Handler{}
	h.ensureInit()
	if err := h.authorize(context.Background()); err == nil || !strings.Contains(err.Error(), "marked bad") {
		t.Fatalf("got %v", err)
	}
}
