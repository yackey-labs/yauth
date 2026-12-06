package bearer_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// newVerificationStack builds email-password + bearer with email
// verification required either by the email-password plugin's own flag or
// by the host-level one, and registers an account that has not verified.
func newVerificationStack(t *testing.T, pluginFlag, hostFlag bool) (*stack, *memrepo.Repo, string) {
	t.Helper()
	r := memrepo.New()
	cfg := yauth.NewDefaultConfig()
	cfg.RequireEmailVerification = hostFlag
	ya, err := yauth.New(r, cfg).
		WithJWTSecret([]byte(jwtSecret)).
		WithPlugin(emailpassword.New(emailpassword.Config{
			HIBPCheck:                false,
			HIBPCheckSet:             true,
			RequireEmailVerification: pluginFlag,
		})).
		WithPlugin(bearer.New(bearer.Config{})).
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s := &stack{srv: srv, cookies: &http.Client{}}

	res := s.post(t, s.cookies, "/api/auth/register", map[string]string{
		"email": testEmail, "password": testPassword,
	})
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d (%s)", res.StatusCode, drain(res))
	}
	res.Body.Close()
	u, err := r.GetUserByEmail(context.Background(), testEmail)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if u.EmailVerified {
		t.Fatalf("setup: a fresh registration should be unverified")
	}
	return s, r, u.ID
}

func assertRefusedUnverified(t *testing.T, s *stack, path string) {
	t.Helper()
	res := s.post(t, &http.Client{}, path, map[string]string{
		"email": testEmail, "password": testPassword,
	})
	body := drain(res)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body, "verify your email before logging in") {
		t.Fatalf("%s for an unverified account: got %d %s, want 403 verify your email", path, res.StatusCode, body)
	}
}

func TestToken_RefusesAnUnverifiedAccountWhenEmailPasswordRequiresVerification(t *testing.T) {
	s, _, _ := newVerificationStack(t, true, false)
	assertRefusedUnverified(t, s, "/api/auth/login")
	assertRefusedUnverified(t, s, "/api/auth/token")
}

func TestToken_RefusesAnUnverifiedAccountWhenTheHostRequiresVerification(t *testing.T) {
	s, _, _ := newVerificationStack(t, false, true)
	assertRefusedUnverified(t, s, "/api/auth/login")
	assertRefusedUnverified(t, s, "/api/auth/token")
}

func TestToken_IssuesTokensForAVerifiedAccountWhenVerificationIsRequired(t *testing.T) {
	s, r, userID := newVerificationStack(t, true, true)
	verified := true
	if _, err := r.UpdateUser(context.Background(), userID, domain.UpdateUser{EmailVerified: &verified}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	res := s.post(t, &http.Client{}, "/api/auth/token", map[string]string{
		"email": testEmail, "password": testPassword,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/token for a verified account: %d (%s)", res.StatusCode, drain(res))
	}
	if body := decode(t, res); body.AccessToken == "" {
		t.Fatalf("expected an access token, got %+v", body)
	}
}

func TestToken_UnverifiedAccountStillGetsTokensWhenVerificationIsOff(t *testing.T) {
	s, _, _ := newVerificationStack(t, false, false)
	res := s.post(t, &http.Client{}, "/api/auth/token", map[string]string{
		"email": testEmail, "password": testPassword,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/token with verification off: %d (%s)", res.StatusCode, drain(res))
	}
	res.Body.Close()
}
