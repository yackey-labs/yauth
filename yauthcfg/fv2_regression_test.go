package yauthcfg

import (
	"slices"
	"strings"
	"testing"
)

// TestEnabledPlugins_IncludesSSOSAMLAndAuditExport pins the status report
// against the config surface: both are wired by NewFromConfig but were
// omitted from EnabledPlugins.
func TestEnabledPlugins_IncludesSSOSAMLAndAuditExport(t *testing.T) {
	cfg := &Config{}
	cfg.Plugins.SSOSAML.Enabled = true
	cfg.Plugins.AuditExport.Enabled = true
	got := cfg.EnabledPlugins()
	for _, want := range []string{"sso_saml", "audit_export"} {
		if !slices.Contains(got, want) {
			t.Errorf("EnabledPlugins() = %v, missing %q", got, want)
		}
	}
}

// TestValidate_CookiePrefixes pins RFC 6265bis: a __Host-/__Secure- named
// cookie with the wrong attributes is discarded by every browser, so the
// config must be refused rather than shipped.
func TestValidate_CookiePrefixes(t *testing.T) {
	cases := []struct {
		name, cookie, path, domain string
		secure                     bool
		wantErr                    bool
	}{
		{"__Host- ok", "__Host-yauth", "/", "", true, false},
		{"__Host- no secure", "__Host-yauth", "/", "", false, true},
		{"__Host- bad path", "__Host-yauth", "/app", "", true, true},
		{"__Host- has domain", "__Host-yauth", "/", "example.com", true, true},
		{"__Secure- ok", "__Secure-yauth", "/", "", true, false},
		{"__Secure- no secure", "__Secure-yauth", "/", "", false, true},
		{"leading whitespace", " __Secure-yauth", "/", "", true, true},
		{"invalid token", "bad name", "/", "", true, true},
	}
	for _, tc := range cases {
		cfg := &Config{}
		cfg.Database.Driver = "memory"
		cfg.Session.CookieName = tc.cookie
		cfg.Session.CookiePath = tc.path
		cfg.Session.CookieDomain = tc.domain
		cfg.Session.CookieSecure = tc.secure
		err := cfg.Validate()
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: Validate() = %v, wantErr=%v", tc.name, err, tc.wantErr)
		}
		if err != nil && !strings.Contains(err.Error(), "cookie_name") {
			t.Errorf("%s: error does not name cookie_name: %v", tc.name, err)
		}
	}
}
