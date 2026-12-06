package emailpassword_test

// /change-password verifies the current password, so anyone holding a
// session — a stolen cookie, a borrowed laptop — can use it to guess the
// account password. Those guesses must cost what a guess at /login costs:
// they draw on the same per-IP login budget and each miss counts toward
// lockout, so a session is not a way around either limit.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/lockout"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

const (
	guessedAccount  = "guessed@example.com"
	currentPassword = "the-real-password-123"
	wantedPassword  = "attacker-chosen-456"
)

func newChangePasswordServer(t *testing.T, loginMax int, withLockout bool) (*httptest.Server, repo.Repository) {
	t.Helper()
	r := memrepo.New()
	cfg := yauth.NewDefaultConfig()
	cfg.RateLimit.Login.Max = yauth.RateLimitMax(loginMax)
	b := yauth.New(r, cfg).
		WithPlugin(emailpassword.New(emailpassword.Config{
			MinPasswordLength: 8,
			HIBPCheck:         false,
			HIBPCheckSet:      true,
		}))
	if withLockout {
		b = b.WithPlugin(lockout.New(lockout.Config{
			MaxAttempts:      3,
			LockoutDurations: []time.Duration{time.Hour},
		}))
	}
	ya, err := b.Build()
	if err != nil {
		t.Fatalf("build yauth: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, r
}

func sessionClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	registerUser(t, srv, guessedAccount, currentPassword)
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	login(t, cl, srv, guessedAccount, currentPassword)
	return cl
}

type refusal struct {
	status int
	detail string
}

func changePassword(t *testing.T, cl *http.Client, srv *httptest.Server, current string) refusal {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"current_password": current, "new_password": wantedPassword})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/auth/change-password", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	res, err := cl.Do(req)
	if err != nil {
		t.Fatalf("change-password: %v", err)
	}
	var problem struct {
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal([]byte(drain(res)), &problem)
	return refusal{status: res.StatusCode, detail: problem.Detail}
}

func assertPasswordUnchanged(t *testing.T, r repo.Repository) {
	t.Helper()
	u, err := r.GetUserByEmail(context.Background(), guessedAccount)
	if err != nil {
		t.Fatalf("lookup user: %v", err)
	}
	pw, err := r.GetPasswordByUserID(context.Background(), u.ID)
	if err != nil {
		t.Fatalf("load password: %v", err)
	}
	if ok, _ := auth.VerifyPassword(currentPassword, pw.PasswordHash); !ok {
		t.Fatalf("the password was changed by a caller who should already have been stopped")
	}
}

func TestChangePassword_WrongCurrentPasswordsCountTowardLockout(t *testing.T) {
	srv, r := newChangePasswordServer(t, 0, true)
	cl := sessionClient(t, srv)

	for i := range 3 {
		if got := changePassword(t, cl, srv, "wrong-guess-"+string(rune('a'+i))); got.status != http.StatusUnauthorized {
			t.Fatalf("wrong guess %d: got %d %q; want 401", i+1, got.status, got.detail)
		}
	}

	got := changePassword(t, cl, srv, currentPassword)
	if got.status == http.StatusOK {
		t.Fatalf("the right current password was accepted after three misses locked the account — " +
			"guesses at /change-password are not counted by lockout")
	}
	if got.status != http.StatusTooManyRequests || got.detail != "Account locked" {
		t.Fatalf("after the lock: got %d %q; want 429 \"Account locked\" for the session holder", got.status, got.detail)
	}
	assertPasswordUnchanged(t, r)
}

func TestChangePassword_GuessesDrawOnTheLoginRateLimit(t *testing.T) {
	const budget = 4 // the login that opened the session spends one
	srv, r := newChangePasswordServer(t, budget, false)
	cl := sessionClient(t, srv)

	for i := range budget - 1 {
		if got := changePassword(t, cl, srv, "wrong-guess-"+string(rune('a'+i))); got.status != http.StatusUnauthorized {
			t.Fatalf("wrong guess %d: got %d %q; want 401", i+1, got.status, got.detail)
		}
	}

	got := changePassword(t, cl, srv, currentPassword)
	if got.status != http.StatusTooManyRequests || got.detail != middleware.RateLimitedDetail {
		t.Fatalf("guess past the login budget: got %d %q; want 429 %q", got.status, got.detail, middleware.RateLimitedDetail)
	}
	assertPasswordUnchanged(t, r)
}

func TestChangePassword_RightCurrentPasswordStillChangesIt(t *testing.T) {
	srv, _ := newChangePasswordServer(t, 10, true)
	cl := sessionClient(t, srv)

	if got := changePassword(t, cl, srv, currentPassword); got.status != http.StatusOK {
		t.Fatalf("change-password with the right current password: got %d %q", got.status, got.detail)
	}
}
