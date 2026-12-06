package yauth_test

// A sign-in whose auth-event pipeline errors must refuse and issue nothing.
//
// The pipeline's decision is what stands between a verified password and a
// session: the MFA gate answers RequireMfa there, lockout answers Block. If a
// handler cannot reach its decision — the MFA gate cannot read whether the
// account has a second factor, or cannot store the challenge — and the route
// treats the error as "no objection", the second factor is skipped for
// whoever can make that read fail.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/pquerna/otp/totp"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/events"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/mfa"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

const (
	failClosedEmail    = "dana@example.test"
	failClosedPassword = "correct-horse-battery-staple-42"
	// failClosedDetail is the handler error text. It must never reach the
	// client: the 500 is generic.
	failClosedDetail = "replica unreachable: pq: connection reset"
)

var errBackend = errors.New(failClosedDetail)

// mfaStoreFaults makes the MFA gate's own reads and writes fail on demand,
// standing in for a flaky database or replica. Each fault is off until
// armed, so the same stack proves the healthy path first.
type mfaStoreFaults struct {
	repo.Repository
	totpRead       atomic.Bool
	challengeWrite atomic.Bool
}

func (r *mfaStoreFaults) GetTOTPByUserID(ctx context.Context, userID string, verifiedOnly *bool) (*domain.TOTPSecret, error) {
	if r.totpRead.Load() {
		return nil, errBackend
	}
	return r.Repository.GetTOTPByUserID(ctx, userID, verifiedOnly)
}

// SetChallenge fails only the MFA plugin's pending-session writes, so a
// failure here cannot be mistaken for some other challenge write on the path.
func (r *mfaStoreFaults) SetChallenge(ctx context.Context, key, value string, ttl time.Duration) error {
	if r.challengeWrite.Load() && strings.HasPrefix(key, "mfa_pending:") {
		return errBackend
	}
	return r.Repository.SetChallenge(ctx, key, value, ttl)
}

// erroringListener is a custom plugin's handler that fails on one event
// type once armed. Its decision alongside the error is decision, which is
// Continue unless a test sets a refusal.
type erroringListener struct {
	on       events.EventType
	decision events.Decision
	armed    atomic.Bool
}

func (l *erroringListener) Name() string { return "test-erroring-listener" }

func (l *erroringListener) Routes(host plugin.PluginHost, _ plugin.Router, _ huma.API, _ string) {
	host.RegisterEventHandler(l)
}

func (l *erroringListener) Handle(_ context.Context, ev events.AuthEvent) (events.Decision, error) {
	if !l.armed.Load() || ev.Type != l.on {
		return events.Continue(), nil
	}
	return l.decision, errBackend
}

type failClosedEnv struct {
	srv      *httptest.Server
	repo     *mfaStoreFaults
	listener *erroringListener
	browser  *http.Client
}

func newFailClosedEnv(t *testing.T, listener *erroringListener) *failClosedEnv {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	mfaPlugin, err := mfa.New(mfa.Config{EncryptionKey: key, Issuer: "yauth-test"})
	if err != nil {
		t.Fatalf("mfa.New: %v", err)
	}
	if listener == nil {
		listener = &erroringListener{}
	}
	r := &mfaStoreFaults{Repository: memrepo.New()}
	ya, err := yauth.New(r, yauth.NewDefaultConfig()).
		WithJWTSecret([]byte(secJWTSecret)).
		WithPlugin(emailpassword.New(emailpassword.Config{HIBPCheck: false, HIBPCheckSet: true})).
		WithPlugin(bearer.New(bearer.Config{})).
		WithPlugin(mfaPlugin).
		WithPlugin(listener).
		Build()
	if err != nil {
		t.Fatalf("build yauth: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	jar, _ := cookiejar.New(nil)
	env := &failClosedEnv{srv: srv, repo: r, listener: listener, browser: &http.Client{Jar: jar}}
	env.register(t)
	return env
}

// post sends a JSON body. A nil client means a fresh one with no cookies.
func (e *failClosedEnv) post(t *testing.T, cl *http.Client, path string, body any) (*http.Response, string) {
	t.Helper()
	if cl == nil {
		cl = &http.Client{}
	}
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode: %v", err)
		}
	}
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/api/auth"+path, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := cl.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res, string(raw)
}

// register signs the account up, proves its address and leaves the browser
// client holding a session, which TOTP enrolment needs.
func (e *failClosedEnv) register(t *testing.T) {
	t.Helper()
	creds := map[string]string{"email": failClosedEmail, "password": failClosedPassword}
	if res, body := e.post(t, e.browser, "/register", creds); res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d (%s)", res.StatusCode, body)
	}
	if res, body := e.post(t, e.browser, "/login", creds); res.StatusCode != http.StatusOK {
		t.Fatalf("login after register: %d (%s)", res.StatusCode, body)
	}
	verified := true
	if _, err := e.repo.UpdateUser(context.Background(), e.userID(t), domain.UpdateUser{EmailVerified: &verified}); err != nil {
		t.Fatalf("verify address: %v", err)
	}
}

func (e *failClosedEnv) userID(t *testing.T) string {
	t.Helper()
	u, err := e.repo.GetUserByEmail(context.Background(), failClosedEmail)
	if err != nil {
		t.Fatalf("lookup user: %v", err)
	}
	return u.ID
}

// enrolTOTP confirms a real second factor and returns its secret. The
// confirmation uses the previous step's code so the current step is still
// unspent for the sign-in that follows.
func (e *failClosedEnv) enrolTOTP(t *testing.T) string {
	t.Helper()
	res, body := e.post(t, e.browser, "/mfa/totp/setup", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("totp setup: %d (%s)", res.StatusCode, body)
	}
	var setup struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(body), &setup); err != nil {
		t.Fatalf("decode setup: %v", err)
	}
	code, err := totp.GenerateCode(setup.Secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatalf("totp code: %v", err)
	}
	if res, body := e.post(t, e.browser, "/mfa/totp/confirm", map[string]string{"code": code}); res.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm: %d (%s)", res.StatusCode, body)
	}
	return setup.Secret
}

func (e *failClosedEnv) sessionCount(t *testing.T) int {
	t.Helper()
	uid := e.userID(t)
	rows, _, err := e.repo.ListSessions(context.Background(), domain.ListSessionsFilters{UserID: &uid, Limit: 1000})
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	return len(rows)
}

func (e *failClosedEnv) passwordLogin(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	return e.post(t, nil, path, map[string]string{"email": failClosedEmail, "password": failClosedPassword})
}

// pendingChallenge signs in with the password at path and returns the
// challenge id the MFA gate answered with.
func (e *failClosedEnv) pendingChallenge(t *testing.T, path string) string {
	t.Helper()
	res, body := e.passwordLogin(t, path)
	var out struct {
		RequireMfa       bool   `json:"require_mfa"`
		PendingSessionID string `json:"pending_session_id"`
	}
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &out) != nil || !out.RequireMfa || out.PendingSessionID == "" {
		t.Fatalf("%s with a second factor enrolled: want a challenge, got %d (%s)", path, res.StatusCode, body)
	}
	return out.PendingSessionID
}

// assertRefusedIssuingNothing is the property that matters: not "looks like
// an error" but no session cookie, no session row and no token, behind a
// generic 500 that does not repeat the handler's error.
func assertRefusedIssuingNothing(t *testing.T, env *failClosedEnv, sessionsBefore int, res *http.Response, body string) {
	t.Helper()
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500 (%s)", res.StatusCode, body)
	}
	if got := res.Header.Get("Set-Cookie"); got != "" {
		t.Errorf("a refused sign-in set a cookie: %q", got)
	}
	if strings.Contains(body, "access_token") || strings.Contains(body, "refresh_token") {
		t.Errorf("a refused sign-in returned tokens: %s", body)
	}
	if strings.Contains(body, "pending_session_id") {
		t.Errorf("a refused sign-in handed out a challenge: %s", body)
	}
	if strings.Contains(body, "replica unreachable") {
		t.Errorf("the 500 leaked the handler's error: %s", body)
	}
	if got := env.sessionCount(t); got != sessionsBefore {
		t.Errorf("session rows went from %d to %d on a refused sign-in", sessionsBefore, got)
	}
}

// TestSignIn_SecondFactorStateUnreadable_RefusesAndIssuesNothing is the
// reported hole: the MFA gate errors, the route drops the error, and the
// password alone buys a full session or token pair.
func TestSignIn_SecondFactorStateUnreadable_RefusesAndIssuesNothing(t *testing.T) {
	faults := map[string]func(*mfaStoreFaults) *atomic.Bool{
		"second factor unreadable":   func(r *mfaStoreFaults) *atomic.Bool { return &r.totpRead },
		"challenge cannot be stored": func(r *mfaStoreFaults) *atomic.Bool { return &r.challengeWrite },
	}
	for name, fault := range faults {
		for _, route := range []string{"/login", "/token"} {
			t.Run(name+" at "+route, func(t *testing.T) {
				env := newFailClosedEnv(t, nil)
				env.enrolTOTP(t)
				env.pendingChallenge(t, route)

				fault(env.repo).Store(true)
				before := env.sessionCount(t)
				res, body := env.passwordLogin(t, route)
				assertRefusedIssuingNothing(t, env, before, res, body)
			})
		}
	}
}

// TestSignIn_ListenerErrorOnSucceeded_RefusesAndIssuesNothing covers any
// other login.succeeded listener: its error is a failed sign-in, not a pass.
func TestSignIn_ListenerErrorOnSucceeded_RefusesAndIssuesNothing(t *testing.T) {
	for _, route := range []string{"/login", "/token"} {
		t.Run(route, func(t *testing.T) {
			listener := &erroringListener{on: events.EventLoginSucceeded}
			env := newFailClosedEnv(t, listener)

			listener.armed.Store(true)
			before := env.sessionCount(t)
			res, body := env.passwordLogin(t, route)
			assertRefusedIssuingNothing(t, env, before, res, body)
		})
	}
}

// TestSignIn_ListenerErrorOnAttempt_RefusesAndIssuesNothing: login.attempt
// is where lockout says no, so an error there cannot read as a yes either.
func TestSignIn_ListenerErrorOnAttempt_RefusesAndIssuesNothing(t *testing.T) {
	for _, route := range []string{"/login", "/token"} {
		t.Run(route, func(t *testing.T) {
			listener := &erroringListener{on: events.EventLoginAttempt}
			env := newFailClosedEnv(t, listener)

			listener.armed.Store(true)
			before := env.sessionCount(t)
			res, body := env.passwordLogin(t, route)
			assertRefusedIssuingNothing(t, env, before, res, body)
		})
	}
}

// TestSignIn_ListenerErrorOnSecondFactorCompletion_RefusesAndIssuesNothing
// covers the second leg: completing a challenge emits its own login.attempt
// (the lockout gate) and login.succeeded, and an error on either must not
// mint the session or tokens.
func TestSignIn_ListenerErrorOnSecondFactorCompletion_RefusesAndIssuesNothing(t *testing.T) {
	legs := map[string]string{"/login": "/mfa/verify", "/token": "/token/mfa"}
	for first, second := range legs {
		for _, on := range []events.EventType{events.EventLoginAttempt, events.EventLoginSucceeded} {
			t.Run(strings.TrimPrefix(second, "/")+"/"+string(on), func(t *testing.T) {
				listener := &erroringListener{on: on}
				env := newFailClosedEnv(t, listener)
				secret := env.enrolTOTP(t)
				pending := env.pendingChallenge(t, first)

				listener.armed.Store(true)
				code, err := totp.GenerateCode(secret, time.Now())
				if err != nil {
					t.Fatalf("totp code: %v", err)
				}
				before := env.sessionCount(t)
				res, body := env.post(t, nil, second, map[string]string{"pending_session_id": pending, "code": code})
				assertRefusedIssuingNothing(t, env, before, res, body)
			})
		}
	}
}

// TestSignIn_HandlerRefusalWithAnError_KeepsTheHandlersAnswer: a lockout-style
// check that answers "invalid email or password" and also errors must still
// give that answer. Rewriting it into a 500 would tell an anonymous caller
// which accounts the check errors on.
func TestSignIn_HandlerRefusalWithAnError_KeepsTheHandlersAnswer(t *testing.T) {
	for _, path := range []string{"/login", "/token"} {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			listener := &erroringListener{
				on:       events.EventLoginAttempt,
				decision: events.Block(http.StatusUnauthorized, "invalid email or password"),
			}
			env := newFailClosedEnv(t, listener)

			listener.armed.Store(true)
			before := env.sessionCount(t)
			res, body := env.passwordLogin(t, path)
			if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "invalid email or password") {
				t.Fatalf("status = %d (%s), want the handler's own 401", res.StatusCode, body)
			}
			if res.Header.Get("Set-Cookie") != "" || strings.Contains(body, "access_token") {
				t.Fatalf("a refused sign-in issued a credential: %s", body)
			}
			if got := env.sessionCount(t); got != before {
				t.Fatalf("session rows %d -> %d", before, got)
			}
		})
	}
}

// TestChangePassword_ListenerErrorOnAttempt_KeepsThePassword: the
// current-password check is a credential check behind the same lockout gate.
func TestChangePassword_ListenerErrorOnAttempt_KeepsThePassword(t *testing.T) {
	listener := &erroringListener{on: events.EventLoginAttempt}
	env := newFailClosedEnv(t, listener)

	listener.armed.Store(true)
	res, body := env.post(t, env.browser, "/change-password", map[string]string{
		"current_password": failClosedPassword,
		"new_password":     "a-different-passphrase-entirely-99",
	})
	if res.StatusCode != http.StatusInternalServerError || !strings.Contains(body, "unable to change password") {
		t.Fatalf("status = %d (%s), want 500 unable to change password", res.StatusCode, body)
	}
	listener.armed.Store(false)
	if res, body := env.passwordLogin(t, "/login"); res.StatusCode != http.StatusOK {
		t.Fatalf("the old password stopped working after a refused change: %d (%s)", res.StatusCode, body)
	}
}

// TestSignIn_HealthyPipeline_Unchanged is the control for every test above:
// with the faults and listener in place but disarmed, sign-ins with and
// without a second factor behave as they always have.
func TestSignIn_HealthyPipeline_Unchanged(t *testing.T) {
	env := newFailClosedEnv(t, &erroringListener{on: events.EventLoginSucceeded})

	before := env.sessionCount(t)
	res, body := env.passwordLogin(t, "/login")
	if res.StatusCode != http.StatusOK || res.Header.Get("Set-Cookie") == "" {
		t.Fatalf("/login without a second factor: want 200 and a cookie, got %d (%s)", res.StatusCode, body)
	}
	if got := env.sessionCount(t); got != before+1 {
		t.Fatalf("/login without a second factor: session rows %d -> %d", before, got)
	}
	res, body = env.passwordLogin(t, "/token")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "access_token") {
		t.Fatalf("/token without a second factor: want tokens, got %d (%s)", res.StatusCode, body)
	}

	secret := env.enrolTOTP(t)
	pending := env.pendingChallenge(t, "/login")
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp code: %v", err)
	}
	res, body = env.post(t, nil, "/mfa/verify", map[string]string{"pending_session_id": pending, "code": code})
	if res.StatusCode != http.StatusOK || res.Header.Get("Set-Cookie") == "" {
		t.Fatalf("/mfa/verify: want 200 and a cookie, got %d (%s)", res.StatusCode, body)
	}
}
