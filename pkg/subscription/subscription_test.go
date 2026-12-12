package subscription

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/theairblow/turnable/pkg/version"
)

const testLink = "turnable://example"

func TestFetch(t *testing.T) {
	var agent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent = r.UserAgent()
		h := w.Header()
		h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("My plan")))
		h.Set("Announce", "plain notice")
		h.Set("Support-Url", "https://support.example")
		h.Set("Profile-Web-Page-Url", "https://panel.example/u/1")
		h.Set("Profile-Update-Interval", "6")
		h.Set("Subscription-Userinfo", "upload=10; download=20; total=100; expire=1800000000")
		h.Set("Content-Disposition", `attachment; filename="some%20user"`)
		h.Set("Routing", "happ://routing/onadd/abc")
		h.Set("X-Custom", "yes")
		_, _ = w.Write([]byte(testLink + "\nnot a link\n" + testLink + "2\n"))
	}))
	defer srv.Close()

	sub, err := Fetch(context.Background(), srv.URL, ModeService)
	if err != nil {
		t.Fatal(err)
	}

	if want := "Turnable/" + version.String() + " (service)"; agent != want {
		t.Fatalf("user agent = %q, want %q", agent, want)
	}
	if sub.Title != "My plan" || sub.Announce != "plain notice" || sub.SupportURL != "https://support.example" || sub.WebPageURL != "https://panel.example/u/1" {
		t.Fatalf("text fields: %+v", sub.Info)
	}
	if sub.Used() != 30 || sub.Total != 100 || sub.Expire != 1800000000 {
		t.Fatalf("userinfo: %+v", sub.Info)
	}
	if sub.UpdateInterval != 6*time.Hour || sub.Filename != "some user" || sub.Routing != "happ://routing/onadd/abc" {
		t.Fatalf("other fields: %+v", sub.Info)
	}
	if sub.Headers["x-custom"] != "yes" || sub.Headers["content-length"] != "" {
		t.Fatalf("extra headers: %v", sub.Headers)
	}
	if len(sub.Options) != 2 || sub.Options[1].URL != testLink+"2" {
		t.Fatalf("options: %+v", sub.Options)
	}
}

func TestFetchBase64AndErrors(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(testLink + "\n"))
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.UserAgent(), "(cli)") {
			t.Errorf("user agent = %q", r.UserAgent())
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	sub, err := Fetch(context.Background(), srv.URL, ModeCLI)
	if err != nil || len(sub.Options) != 1 {
		t.Fatalf("base64 body: %v, %+v", err, sub)
	}

	status = http.StatusForbidden
	if _, err := Fetch(context.Background(), srv.URL, ModeCLI); err == nil {
		t.Fatal("an error status was accepted")
	}

	status, body = http.StatusOK, "nothing here"
	if _, err := Fetch(context.Background(), srv.URL, ModeCLI); err == nil {
		t.Fatal("a body without connections was accepted")
	}
}

func TestFind(t *testing.T) {
	s := &Subscription{Options: []Option{{Name: "a"}, {Name: "b"}}}
	if _, i, ok := s.Find("b", 0); !ok || i != 1 {
		t.Fatalf("by name = %d, %v", i, ok)
	}
	if _, _, ok := s.Find("gone", 0); ok {
		t.Fatal("a missing name was replaced by the option at its old index")
	}
	if _, i, ok := (&Subscription{Options: []Option{{}, {}}}).Find("", 1); !ok || i != 1 {
		t.Fatalf("by index = %d, %v", i, ok)
	}
	if _, i, ok := (&Subscription{Options: []Option{{Name: "x"}, {Name: "x"}}}).Find("x", 1); !ok || i != 1 {
		t.Fatalf("duplicate names = %d, %v", i, ok)
	}
	if _, _, ok := s.Find("", 5); ok {
		t.Fatal("an out of range index was found")
	}
}
