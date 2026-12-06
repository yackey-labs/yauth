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

func TestMFAVerify_CodeCheckedBeforeATakeoverClaimGetsNoSession(t *testing.T) {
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
	if _, err := r.UpdateUser(context.Background(), u.ID, domain.UpdateUser{EmailVerified: &unverified}); err != nil {
		t.Fatal(err)
	}
	cl := env.noCookieClient(t)
	pid := env.loginExpectMFAWith(t, cl)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.armed = true

	res := postJSONWith(t, cl, srv.URL+"/api/auth/mfa/verify", map[string]string{"pending_session_id": pid, "code": code})
	body := drain(res)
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
