package auth

import (
	"net/http"
	"testing"
)

// TestResolveCookieDomain_StripsTrailingDot pins the Host reflection rule: a
// trailing-dot Host produced Domain="app.example.com.", which browsers reject
// as an invalid Domain attribute and drop the whole cookie (silent session
// failure in multi-tenant "auto" mode).
func TestResolveCookieDomain_StripsTrailingDot(t *testing.T) {
	cases := map[string]string{
		"app.example.com.":     "app.example.com",
		"app.example.com.:443": "app.example.com",
		"app.example.com:443":  "app.example.com",
		"app.example.com":      "app.example.com",
		"":                     "",
	}
	for host, want := range cases {
		got := ResolveCookieDomain(CookieDomainAuto, &http.Request{Host: host})
		if got != want {
			t.Errorf("ResolveCookieDomain(auto, Host=%q) = %q, want %q", host, got, want)
		}
	}
}
