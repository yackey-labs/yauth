package lockout_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/lockout"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

type resetLinkMailer struct {
	mu    sync.Mutex
	links []string
}

func (m *resetLinkMailer) SendVerification(context.Context, string, string) error { return nil }
func (m *resetLinkMailer) SendAccountExists(context.Context, string) error        { return nil }

func (m *resetLinkMailer) SendPasswordReset(_ context.Context, _, link string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.links = append(m.links, link)
	return nil
}

func (m *resetLinkMailer) awaitLink(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		n := len(m.links)
		var last string
		if n > 0 {
			last = m.links[n-1]
		}
		m.mu.Unlock()
		if last != "" {
			return last
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no password-reset email was sent")
	return ""
}

// Anonymous /login refuses a locked account with the unknown-address answer,
// so a locked owner sees only "invalid email or password" and reaches for
// forgot-password. Redeeming that link proves control of the inbox, exactly
// what an unlock link proves, so it must leave them able to sign in with the
// password they just chose. AutoUnlock=false is the case where nothing else
// would ever clear the lock without an admin.
func TestPasswordReset_ClearsTheLockSoTheNewPasswordSignsIn(t *testing.T) {
	autoUnlock := false
	r := memrepo.New()
	resetMail := &resetLinkMailer{}

	yc := yauth.NewDefaultConfig()
	yc.RateLimit.Login = yauth.RateLimitRule{Max: yauth.RateLimitMax(0)}
	ya, err := yauth.New(r, yc).
		WithPlugin(emailpassword.New(emailpassword.Config{
			HIBPCheck:                false,
			HIBPCheckSet:             true,
			Mailer:                   resetMail,
			PasswordResetLinkBaseURL: "https://example.test/reset",
		})).
		WithPlugin(lockout.New(lockout.Config{
			MaxAttempts:      3,
			LockoutDurations: []time.Duration{time.Hour},
			AutoUnlock:       &autoUnlock,
			Mailer:           &captureMailer{},
		})).
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	register(t, ts, &http.Client{}, probedAccount, probedPassword)
	lockProbedAccount(t, ts.URL, 3)
	if got := loginOnce(t, ts.URL, probedAccount, probedPassword); got.status != http.StatusUnauthorized {
		t.Fatalf("precondition: the right password on a locked account got %d %s, want 401", got.status, got.body)
	}

	c := &http.Client{Timeout: 10 * time.Second}
	if res := postJSON(t, c, ts.URL+"/api/auth/forgot-password", map[string]string{"email": probedAccount}); res.StatusCode != http.StatusOK {
		t.Fatalf("forgot-password: %d %s", res.StatusCode, drain(res))
	} else {
		res.Body.Close()
	}
	token := tokenFromLink(resetMail.awaitLink(t))
	const newPassword = "a brand new passphrase for the reset"
	res := postJSON(t, c, ts.URL+"/api/auth/reset-password", map[string]string{"token": token, "password": newPassword})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reset-password: %d %s", res.StatusCode, drain(res))
	}
	res.Body.Close()

	if got := loginOnce(t, ts.URL, probedAccount, newPassword); got.status != http.StatusOK {
		t.Fatalf("login with the password just set by a reset link answered %d %s; the reset proved inbox control and must clear the lock",
			got.status, got.body)
	}
}
