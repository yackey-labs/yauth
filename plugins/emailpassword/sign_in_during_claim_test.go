package emailpassword_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/mfa"
	"github.com/yackey-labs/yauth/repo/memrepo"
	"github.com/yackey-labs/yauth/yautherr"
)

// claimMidSignIn lets the mailbox owner's takeover claim of an account run to
// completion at one chosen point inside the registrant's request: after the
// request has checked the registrant's password, before it stores what it
// issues.
type claimMidSignIn struct {
	*memrepo.Repo
	t       *testing.T
	userID  string
	at      string
	claimed bool
	// ownerSetsPassword, when set, is the hash the mailbox owner stores right
	// after the claim, as their password reset does.
	ownerSetsPassword string
	// afterPasswordWrite runs once the change-password write has been tried,
	// standing in for a request that lands in that moment.
	afterPasswordWrite func()
	failCreateSession  bool
}

func (r *claimMidSignIn) claimAt(ctx context.Context, step string) {
	if r.claimed || r.at != step {
		return
	}
	r.claimed = true
	u, err := r.Repo.GetUserByID(ctx, r.userID)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := auth.ClaimUnverifiedAccount(ctx, r.Repo, u, auth.InboxProofTakeover); err != nil {
		r.t.Fatal(err)
	}
	if r.ownerSetsPassword != "" {
		if err := r.Repo.UpsertPassword(ctx, domain.NewPassword{UserID: r.userID, PasswordHash: r.ownerSetsPassword}); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *claimMidSignIn) CreateSession(ctx context.Context, in domain.NewSession) error {
	r.claimAt(ctx, "CreateSession")
	if r.failCreateSession {
		return errors.New("session store unavailable")
	}
	return r.Repo.CreateSession(ctx, in)
}

func (r *claimMidSignIn) SetChallenge(ctx context.Context, key, value string, ttl time.Duration) error {
	r.claimAt(ctx, "SetChallenge")
	return r.Repo.SetChallenge(ctx, key, value, ttl)
}

func (r *claimMidSignIn) ReplacePassword(ctx context.Context, in domain.NewPassword, currentHash string) (bool, error) {
	r.claimAt(ctx, "ReplacePassword")
	stored, err := r.Repo.ReplacePassword(ctx, in, currentHash)
	if r.afterPasswordWrite != nil {
		r.afterPasswordWrite()
	}
	return stored, err
}

func newClaimRaceServer(t *testing.T, extra ...plugin.Plugin) (*httptest.Server, *claimMidSignIn) {
	t.Helper()
	r := &claimMidSignIn{Repo: memrepo.New(), t: t}
	cfg := yauth.NewDefaultConfig()
	cfg.SessionTTL = time.Hour
	b := yauth.New(r, cfg).WithPlugin(emailpassword.New(emailpassword.Config{MinPasswordLength: 8, HIBPCheck: false, HIBPCheckSet: true}))
	for _, p := range extra {
		b = b.WithPlugin(p)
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

func assertNoWayBackIn(t *testing.T, r *claimMidSignIn, res *http.Response) {
	t.Helper()
	ctx := context.Background()
	if c := findCookie(res, "yauth_session"); c != nil && c.Value != "" {
		t.Error("the registrant was handed a session cookie")
	}
	if _, n, _ := r.Repo.ListSessions(ctx, domain.ListSessionsFilters{UserID: &r.userID}); n != 0 {
		t.Errorf("%d sessions remain on the claimed account", n)
	}
	if _, err := r.Repo.GetPasswordByUserID(ctx, r.userID); !errors.Is(err, yautherr.ErrNotFound) {
		t.Errorf("the claimed account still has a password the owner did not set (err %v)", err)
	}
}

func TestLogin_PasswordCheckedBeforeATakeoverClaimGetsNoSession(t *testing.T) {
	const email = "victim@corp.example"
	srv, r := newClaimRaceServer(t)
	r.userID = seedPreProofAccount(t, r.Repo, email, false).ID
	r.at = "CreateSession"

	res := postJSON(t, srv.URL+"/api/auth/login", map[string]any{"email": email, "password": preProofPassword})
	body := drain(res)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d %s, want 401", res.StatusCode, body)
	}
	assertNoWayBackIn(t, r, res)
}

func TestLogin_PasswordCheckedBeforeATakeoverClaimGetsNoMFAChallenge(t *testing.T) {
	const email = "victim@corp.example"
	var key [32]byte
	key[0] = 1
	mfaPlugin, err := mfa.New(mfa.Config{EncryptionKey: key})
	if err != nil {
		t.Fatal(err)
	}
	srv, r := newClaimRaceServer(t, mfaPlugin)
	r.userID = seedPreProofAccount(t, r.Repo, email, false).ID
	if err := r.Repo.CreateTOTP(context.Background(), domain.NewTOTPSecret{ID: uuid.NewString(), UserID: r.userID, EncryptedSecret: "enc", Verified: true, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	r.at = "SetChallenge"

	res := postJSON(t, srv.URL+"/api/auth/login", map[string]any{"email": email, "password": preProofPassword})
	body := drain(res)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d %s, want 401 with no pending_session_id", res.StatusCode, body)
	}
}

// signedInForChangePassword signs the registrant in and returns their
// session cookie, ready for a change-password request.
func signedInForChangePassword(t *testing.T, srvURL, email string) *http.Cookie {
	t.Helper()
	login := postJSON(t, srvURL+"/api/auth/login", map[string]any{"email": email, "password": preProofPassword})
	drain(login)
	cookie := findCookie(login, "yauth_session")
	if cookie == nil {
		t.Fatalf("login: %d, no session cookie", login.StatusCode)
	}
	return cookie
}

const registrantsNewPassword = "registrant-new-pw-456"

func changeToRegistrantsNewPassword(t *testing.T, srvURL string, cookie *http.Cookie) (*http.Response, string) {
	t.Helper()
	req := mustNewPostJSON(t, srvURL+"/api/auth/change-password", map[string]any{"current_password": preProofPassword, "new_password": registrantsNewPassword})
	req.AddCookie(cookie)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res, drain(res)
}

func TestChangePassword_RunningWhileATakeoverClaimLeavesNoPasswordOrSession(t *testing.T) {
	const email = "victim@corp.example"
	srv, r := newClaimRaceServer(t)
	r.userID = seedPreProofAccount(t, r.Repo, email, false).ID
	cookie := signedInForChangePassword(t, srv.URL, email)
	r.at = "ReplacePassword"

	res, body := changeToRegistrantsNewPassword(t, srv.URL, cookie)
	if !r.claimed {
		t.Fatal("the claim never ran inside the change")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d %s, want 401", res.StatusCode, body)
	}
	assertNoWayBackIn(t, r, res)
}

func TestChangePassword_RacingATakeoverClaimNeverLetsASignInUseTheNewPassword(t *testing.T) {
	const email = "victim@corp.example"
	srv, r := newClaimRaceServer(t)
	r.userID = seedPreProofAccount(t, r.Repo, email, false).ID
	cookie := signedInForChangePassword(t, srv.URL, email)
	r.at = "ReplacePassword"
	var login *http.Response
	r.afterPasswordWrite = func() {
		login = postJSON(t, srv.URL+"/api/auth/login", map[string]any{"email": email, "password": registrantsNewPassword})
		drain(login)
	}

	res, body := changeToRegistrantsNewPassword(t, srv.URL, cookie)
	if !r.claimed || login == nil {
		t.Fatal("the claim and the sign-in never ran inside the change")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("change-password status = %d %s, want 401", res.StatusCode, body)
	}
	if login.StatusCode != http.StatusUnauthorized {
		t.Errorf("a sign-in with the registrant's new password during the change got %d, want 401", login.StatusCode)
	}
	assertNoWayBackIn(t, r, login)
}

func TestChangePassword_RacingATakeoverClaimKeepsThePasswordTheOwnerSet(t *testing.T) {
	const email = "victim@corp.example"
	const ownersHash = "owners-reset-hash"
	srv, r := newClaimRaceServer(t)
	r.userID = seedPreProofAccount(t, r.Repo, email, false).ID
	cookie := signedInForChangePassword(t, srv.URL, email)
	r.at = "ReplacePassword"
	r.ownerSetsPassword = ownersHash

	res, body := changeToRegistrantsNewPassword(t, srv.URL, cookie)
	if !r.claimed {
		t.Fatal("the claim never ran inside the change")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d %s, want 401", res.StatusCode, body)
	}
	pw, err := r.Repo.GetPasswordByUserID(context.Background(), r.userID)
	if err != nil || pw.PasswordHash != ownersHash {
		t.Errorf("the owner's password was not kept: %+v, %v", pw, err)
	}
}

func TestChangePassword_RacingATakeoverClaimLeavesNoPasswordWhenTheSessionCannotBeIssued(t *testing.T) {
	for _, claimAt := range []string{"ReplacePassword", "CreateSession"} {
		t.Run("claim at "+claimAt, func(t *testing.T) {
			const email = "victim@corp.example"
			srv, r := newClaimRaceServer(t)
			r.userID = seedPreProofAccount(t, r.Repo, email, false).ID
			cookie := signedInForChangePassword(t, srv.URL, email)
			r.at = claimAt
			r.failCreateSession = true

			res, body := changeToRegistrantsNewPassword(t, srv.URL, cookie)
			if !r.claimed {
				t.Fatal("the claim never ran inside the change")
			}
			if res.StatusCode < 400 {
				t.Errorf("status = %d %s, want an error", res.StatusCode, body)
			}
			assertNoWayBackIn(t, r, res)
		})
	}
}
