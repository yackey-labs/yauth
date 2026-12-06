package emailpassword_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// hostWithoutVerificationPolicy hides the host's plugin.EmailVerificationPolicy,
// the way a PluginHost written before that interface existed would.
type hostWithoutVerificationPolicy struct{ plugin.PluginHost }

// onForeignHost registers a plugin against hostWithoutVerificationPolicy, and
// hides the plugin's own policy from the host so only the plugin can enforce it.
type onForeignHost struct{ inner plugin.Plugin }

func (f onForeignHost) Name() string { return f.inner.Name() }

func (f onForeignHost) Routes(host plugin.PluginHost, mux plugin.Router, api huma.API, prefix string) {
	f.inner.Routes(hostWithoutVerificationPolicy{host}, mux, api, prefix)
}

type loginVerificationSetup struct {
	hostRequires   bool
	pluginRequires bool
	foreignHost    bool
}

func newLoginVerificationServer(t *testing.T, s loginVerificationSetup) (*httptest.Server, repo.Repository) {
	t.Helper()
	r := memrepo.New()
	cfg := yauth.NewDefaultConfig()
	cfg.SessionTTL = time.Hour
	cfg.RequireEmailVerification = s.hostRequires
	ep := emailpassword.New(emailpassword.Config{
		MinPasswordLength:        8,
		HIBPCheck:                false,
		HIBPCheckSet:             true,
		RequireEmailVerification: s.pluginRequires,
	})
	if s.foreignHost {
		ep = onForeignHost{ep}
	}
	ya, err := yauth.New(r, cfg).WithPlugin(ep).Build()
	if err != nil {
		t.Fatalf("build yauth: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, r
}

func loginStatus(t *testing.T, srv *httptest.Server, email string) int {
	t.Helper()
	res := postJSON(t, srv.URL+"/api/auth/login", map[string]any{"email": email, "password": preProofPassword})
	defer res.Body.Close()
	return res.StatusCode
}

func TestLogin_EnforcesRequireEmailVerificationFromEitherKey(t *testing.T) {
	cases := []struct {
		name  string
		setup loginVerificationSetup
	}{
		{"email-password plugin key", loginVerificationSetup{pluginRequires: true}},
		{"host key", loginVerificationSetup{hostRequires: true}},
		{"email-password plugin key under a host without a verification policy", loginVerificationSetup{pluginRequires: true, foreignHost: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, r := newLoginVerificationServer(t, tc.setup)
			seedPreProofAccount(t, r, "unverified@corp.example", false)
			seedPreProofAccount(t, r, "verified@corp.example", true)

			if got := loginStatus(t, srv, "unverified@corp.example"); got != http.StatusForbidden {
				t.Fatalf("unverified account: /login = %d, want 403", got)
			}
			if got := loginStatus(t, srv, "verified@corp.example"); got != http.StatusOK {
				t.Fatalf("verified account: /login = %d, want 200", got)
			}
		})
	}
}

func TestLogin_UnverifiedAccountSignsInWhenVerificationIsNotRequired(t *testing.T) {
	srv, r := newLoginVerificationServer(t, loginVerificationSetup{})
	seedPreProofAccount(t, r, "unverified@corp.example", false)

	if got := loginStatus(t, srv, "unverified@corp.example"); got != http.StatusOK {
		t.Fatalf("/login = %d, want 200", got)
	}
}
