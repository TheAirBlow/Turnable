package providers

import "testing"

func TestRouteValidateTarget(t *testing.T) {
	valid := []string{
		"127.0.0.1:443",
		"[::1]:443",
		"localhost:8080",
		"backend.internal:51820",
	}
	for _, target := range valid {
		r := Route{ID: "r", Target: target, Socket: "tcp"}
		if err := r.Validate(); err != nil {
			t.Errorf("Validate(%q) failed: %v", target, err)
		}
	}

	invalid := []string{
		"",
		"example.com",
		":443",
		"   :443",
		"bad host:443",
		"example.com:0",
		"example.com:70000",
		"example.com:abc",
	}
	for _, target := range invalid {
		r := Route{ID: "r", Target: target, Socket: "tcp"}
		if err := r.Validate(); err == nil {
			t.Errorf("Validate(%q) succeeded, want error", target)
		}
	}
}
