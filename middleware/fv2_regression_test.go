package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

type failClosedResolver struct{}

func (failClosedResolver) Name() string { return "fail-closed" }
func (failClosedResolver) Resolve(*http.Request) (*domain.AuthUser, bool, error) {
	return nil, false, errors.New("resolver backend down")
}

// TestResolveAuth_RecognizedFalseWithErrorFailsClosed pins the documented
// resolver contract: recognized=false + non-nil error is a fail-closed
// decision, not "not mine". The old order skipped it, so a third-party
// resolver's backend error failed open and was replaced by "unauthorized".
func TestResolveAuth_RecognizedFalseWithErrorFailsClosed(t *testing.T) {
	m := New(memrepo.New(), Config{}, failClosedResolver{})
	_, err := m.resolveAuthInner(httptest.NewRequest(http.MethodGet, "/", nil))
	if err == nil || !strings.Contains(err.Error(), "resolver backend down") {
		t.Fatalf("resolver error was swallowed: err=%v", err)
	}
}

// TestIdleExceeded_MachineCredentialsFailClosed pins the credential-type
// widening: a JWT/API key has no session row, so its zero CreatedAt used to
// read as "no idle policy" and bypass the org's idle timeout.
func TestIdleExceeded_MachineCredentialsFailClosed(t *testing.T) {
	secs := int64(60)
	enf := auth.NewPolicyEnforcer(&domain.OrganizationPolicy{IdleTimeoutSecs: &secs}, auth.GlobalPolicyDefaults{})
	for _, au := range []*domain.AuthUser{
		{Method: domain.AuthMethodBearer},
		{Method: domain.AuthMethodAPIKey},
		{Method: domain.AuthMethodServiceAccount},
	} {
		if !idleExceeded(enf, au) {
			t.Fatalf("machine credential %q with unknown issue time bypassed a configured idle timeout", au.Method)
		}
	}
	if !idleExceeded(enf, &domain.AuthUser{Method: domain.AuthMethodBearer, IssuedAt: time.Now().Add(-2 * time.Hour)}) {
		t.Fatal("aged bearer credential bypassed the idle timeout")
	}
	if idleExceeded(enf, &domain.AuthUser{Method: domain.AuthMethodBearer, IssuedAt: time.Now()}) {
		t.Fatal("fresh bearer credential was denied")
	}
	aged := &domain.AuthUser{Session: domain.Session{ID: "s1", CreatedAt: time.Now().Add(-2 * time.Hour)}}
	if !idleExceeded(enf, aged) {
		t.Fatal("aged cookie session was not denied")
	}
	fresh := &domain.AuthUser{Session: domain.Session{ID: "s2", CreatedAt: time.Now()}}
	if idleExceeded(enf, fresh) {
		t.Fatal("fresh cookie session was denied")
	}
	noPolicy := auth.NewPolicyEnforcer(nil, auth.GlobalPolicyDefaults{})
	if idleExceeded(noPolicy, &domain.AuthUser{Method: domain.AuthMethodBearer}) {
		t.Fatal("machine credential denied with no idle policy configured")
	}
}
