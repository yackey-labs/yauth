package mfa_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/mfa"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// claimBeforeSessionStored, once armed, runs the mailbox owner's takeover claim
// just before the next session is stored.
type claimBeforeSessionStored struct {
	*memrepo.Repo
	t       *testing.T
	armed   bool
	claimed bool
}

func (r *claimBeforeSessionStored) CreateSession(ctx context.Context, in domain.NewSession) error {
	if r.armed && !r.claimed {
		r.claimed = true
		u, err := r.Repo.GetUserByID(ctx, in.UserID)
		if err != nil {
			r.t.Fatal(err)
		}
		if _, err := auth.ClaimUnverifiedAccount(ctx, r.Repo, u, auth.InboxProofTakeover); err != nil {
			r.t.Fatal(err)
		}
	}
	return r.Repo.CreateSession(ctx, in)
}

// newClaimRaceEnv builds a stack whose account has a confirmed TOTP and an
// address that was never proved, signed out.
func newClaimRaceEnv(t *testing.T) (*testEnv, *claimBeforeSessionStored, *domain.User, string) {
	t.Helper()
	r := &claimBeforeSessionStored{Repo: memrepo.New(), t: t}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	mfaPlugin, err := mfa.New(mfa.Config{EncryptionKey: key})
	if err != nil {
		t.Fatal(err)
	}
	ya, err := yauth.New(r, yauth.NewDefaultConfig()).
		WithPlugin(emailpassword.New(emailpassword.Config{HIBPCheck: false, HIBPCheckSet: true})).
		WithPlugin(mfaPlugin).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	env := &testEnv{srv: srv, cl: &http.Client{Jar: jar}, repo: r}

	env.register(t)
	secret, _ := env.setupAndConfirmMFA(t)
	env.logout(t)
	u, err := r.GetUserByEmail(context.Background(), testEmail)
	if err != nil {
		t.Fatal(err)
	}
	unverified := false
	updated, err := r.UpdateUser(context.Background(), u.ID, domain.UpdateUser{EmailVerified: &unverified})
	if err != nil {
		t.Fatal(err)
	}
	return env, r, &updated, secret
}

func verifyMFA(t *testing.T, env *testEnv, cl *http.Client, pid, secret string) (*http.Response, string) {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	res := postJSONWith(t, cl, env.srv.URL+"/api/auth/mfa/verify", map[string]string{"pending_session_id": pid, "code": code})
	return res, drain(res)
}

func TestMFAVerify_CodeCheckedBeforeATakeoverClaimGetsNoSession(t *testing.T) {
	env, r, u, secret := newClaimRaceEnv(t)
	cl := env.noCookieClient(t)
	pid := env.loginExpectMFAWith(t, cl)
	r.armed = true

	res, body := verifyMFA(t, env, cl, pid, secret)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/mfa/verify = %d %s, want 401", res.StatusCode, body)
	}
	if sc := res.Header.Get("Set-Cookie"); sc != "" {
		t.Errorf("a session cookie was issued (%q)", sc)
	}
	if _, n, _ := r.ListSessions(context.Background(), domain.ListSessionsFilters{UserID: &u.ID}); n != 0 {
		t.Errorf("%d sessions remain on the claimed account", n)
	}
}

func TestMFAVerify_ChallengeOpenedBeforeATakeoverClaimGetsNoSession(t *testing.T) {
	ctx := context.Background()
	env, r, u, secret := newClaimRaceEnv(t)
	cl := env.noCookieClient(t)
	pid := env.loginExpectMFAWith(t, cl)
	if claimed, err := auth.ClaimUnverifiedAccount(ctx, r.Repo, u, auth.InboxProofTakeover); err != nil || !claimed {
		t.Fatalf("claim: %v, %v", claimed, err)
	}

	res, body := verifyMFA(t, env, cl, pid, secret)
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/mfa/verify = %d %s, want 401", res.StatusCode, body)
	}
	if sc := res.Header.Get("Set-Cookie"); sc != "" {
		t.Errorf("a session cookie was issued (%q)", sc)
	}
	if _, n, _ := r.ListSessions(ctx, domain.ListSessionsFilters{UserID: &u.ID}); n != 0 {
		t.Errorf("%d sessions remain on the claimed account", n)
	}
}

func TestMFAVerify_ChallengeOpenedAfterATakeoverClaimCompletes(t *testing.T) {
	ctx := context.Background()
	env, r, u, secret := newClaimRaceEnv(t)
	if claimed, err := auth.ClaimUnverifiedAccount(ctx, r.Repo, u, auth.InboxProofTakeover); err != nil || !claimed {
		t.Fatalf("claim: %v, %v", claimed, err)
	}
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.UpsertPassword(ctx, domain.NewPassword{UserID: u.ID, PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	cl := env.noCookieClient(t)
	pid := env.loginExpectMFAWith(t, cl)

	res, body := verifyMFA(t, env, cl, pid, secret)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/mfa/verify = %d %s, want 200 for the owner's challenge", res.StatusCode, body)
	}
}
