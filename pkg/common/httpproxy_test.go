package common

import (
	"net/url"
	"testing"

	"github.com/theairblow/turnable/pkg/flags"
)

func TestProxyFor(t *testing.T) {
	target, _ := url.Parse("https://example.com/")
	t.Cleanup(func() { _ = flags.Set("http_proxy", "") })

	for _, raw := range []string{"http://127.0.0.1:8080", "https://proxy.example:443", "socks5://user:pw@127.0.0.1:1080", "socks5h://127.0.0.1:1080"} {
		if err := flags.Set("http_proxy", raw); err != nil {
			t.Fatal(err)
		}
		got, err := ProxyFor(target)
		if err != nil || got.String() != raw {
			t.Errorf("ProxyFor with %q = %v, %v", raw, got, err)
		}
	}

	for _, raw := range []string{"ftp://127.0.0.1:21", "127.0.0.1:8080", "socks5://"} {
		if err := flags.Set("http_proxy", raw); err != nil {
			t.Fatal(err)
		}
		if got, err := ProxyFor(target); err == nil {
			t.Errorf("ProxyFor with %q = %v, want an error", raw, got)
		}
	}
}
