package bearer_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/mfa"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// claimMidSignIn lets the mailbox owner's takeover claim of an account run to
// completion at one chosen point inside the registrant's request: after the
// request has checked the registrant's credential, before it stores what it
// issues. It remembers the refresh tokens stored after the claim.
type claimMidSignIn struct {
	*memrepo.Repo
	t           *testing.T
	userID      string
	at          string
	claimed     bool
	lateRefresh []string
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
}

func (r *claimMidSignIn) CreateRefreshToken(ctx context.Context, in domain.NewRefreshToken) error {
	r.claimAt(ctx, "CreateRefreshToken")
	if r.claimed {
		r.lateRefresh = append(r.lateRefresh, in.TokenHash)
	}
	return r.Repo.CreateRefreshToken(ctx, in)
}

func (r *claimMidSignIn) SetChallenge(ctx context.Context, key, value string, ttl time.Duration) error {
	r.claimAt(ctx, "SetChallenge")
	return r.Repo.SetChallenge(ctx, key, value, ttl)
}

func (r *claimMidSignIn) assertLateRefreshTokensRevoked(t *testing.T) {
	t.Helper()
	for _, h := range r.lateRefresh {
		if rt, _ := r.Repo.GetRefreshTokenByHash(context.Background(), h); rt != nil && !rt.Revoked {
			t.Error("a refresh token stored after the claim is still live")
		}
	}
}

func newClaimRaceStack(t *testing.T, extra ...plugin.Plugin) (*stack, *claimMidSignIn) {
	t.Helper()
	r := &claimMidSignIn{Repo: memrepo.New(), t: t}
	b := yauth.New(r, yauth.NewDefaultConfig()).
		WithJWTSecret([]byte(jwtSecret)).
		WithPlugin(emailpassword.New(emailpassword.Config{HIBPCheck: false, HIBPCheckSet: true}))
	for _, p := range extra {
		b = b.WithPlugin(p)
	}
	ya, err := b.WithPlugin(bearer.New(bearer.Config{})).Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s := &stack{srv: srv, cookies: &http.Client{}, repo: r.Repo}
	res := s.post(t, s.cookies, "/api/auth/register", map[string]string{"email": testEmail, "password": testPassword})
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		t.Fatalf("register: %d (%s)", res.StatusCode, drain(res))
	}
	res.Body.Close()
	u, err := r.Repo.GetUserByEmail(context.Background(), testEmail)
	if err != nil || u.EmailVerified {
		t.Fatalf("setup: want an unverified registration, got %+v, %v", u, err)
	}
	r.userID = u.ID
	return s, r
}

func TestToken_PasswordCheckedBeforeATakeoverClaimGetsNoTokens(t *testing.T) {
	s, r := newClaimRaceStack(t)
	r.at = "CreateRefreshToken"

	res := s.post(t, &http.Client{}, "/api/auth/token", map[string]string{"email": testEmail, "password": testPassword})
	body := drain(res)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/token = %d %s, want 401", res.StatusCode, body)
	}
	r.assertLateRefreshTokensRevoked(t)
}

func TestToken_PasswordCheckedBeforeATakeoverClaimGetsNoMFAChallenge(t *testing.T) {
	var key [32]byte
	key[0] = 1
	mfaPlugin, err := mfa.New(mfa.Config{EncryptionKey: key})
	if err != nil {
		t.Fatal(err)
	}
	s, r := newClaimRaceStack(t, mfaPlugin)
	if err := r.Repo.CreateTOTP(context.Background(), domain.NewTOTPSecret{ID: uuid.NewString(), UserID: r.userID, EncryptedSecret: "enc", Verified: true, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	r.at = "SetChallenge"

	res := s.post(t, &http.Client{}, "/api/auth/token", map[string]string{"email": testEmail, "password": testPassword})
	body := drain(res)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/token = %d %s, want 401 with no pending_session_id", res.StatusCode, body)
	}
}

func TestRefresh_RotationRunningWhileATakeoverClaimGetsNoTokens(t *testing.T) {
	s, r := newClaimRaceStack(t)
	pair := decode(t, s.post(t, &http.Client{}, "/api/auth/token", map[string]string{"email": testEmail, "password": testPassword}))
	if pair.RefreshToken == "" {
		t.Fatal("setup: /token returned no refresh token")
	}
	r.at = "CreateRefreshToken"

	res := s.post(t, &http.Client{}, "/api/auth/token/refresh", map[string]string{"refresh_token": pair.RefreshToken})
	body := drain(res)
	if !r.claimed {
		t.Fatal("the claim never ran inside the rotation")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/token/refresh = %d %s, want 401", res.StatusCode, body)
	}
	r.assertLateRefreshTokensRevoked(t)
}

func (r *claimMidSignIn) GetTOTPByUserID(ctx context.Context, userID string, verified *bool) (*domain.TOTPSecret, error) {
	r.claimAt(ctx, "GetTOTPByUserID")
	return r.Repo.GetTOTPByUserID(ctx, userID, verified)
}

// openTOTPChallenge enrols a TOTP on the account while its address is
// verified, as an account enrolled before second factors required that could
// have, puts the address back to unproved, and opens a /token challenge.
// It returns the pending session id and the TOTP secret.
func openTOTPChallenge(t *testing.T, s *stack, r *claimMidSignIn) (string, string) {
	t.Helper()
	ctx := context.Background()
	verified, unverified := true, false
	if _, err := r.Repo.UpdateUser(ctx, r.userID, domain.UpdateUser{EmailVerified: &verified}); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	s.cookies = &http.Client{Jar: jar}
	res := s.post(t, s.cookies, "/api/auth/login", map[string]string{"email": testEmail, "password": testPassword})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login: %d (%s)", res.StatusCode, drain(res))
	}
	res.Body.Close()
	secret := s.enrolTOTP(t)
	if _, err := r.Repo.UpdateUser(ctx, r.userID, domain.UpdateUser{EmailVerified: &unverified}); err != nil {
		t.Fatal(err)
	}
	res = s.post(t, &http.Client{}, "/api/auth/token", map[string]string{"email": testEmail, "password": testPassword})
	first := decode(t, res)
	if !first.RequireMfa || first.PendingSessionID == "" {
		t.Fatalf("expected an MFA challenge, got %+v", first)
	}
	return first.PendingSessionID, secret
}

func completeTokenMFA(t *testing.T, s *stack, pending, secret string) (*http.Response, tokenBody) {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	res := s.post(t, &http.Client{}, "/api/auth/token/mfa", map[string]string{"pending_session_id": pending, "code": code})
	return res, decode(t, res)
}

func TestTokenMFA_ChallengeOpenedBeforeATakeoverClaimGetsNoTokens(t *testing.T) {
	s, r := newClaimRaceStack(t, newMFAPlugin(t))
	pending, secret := openTOTPChallenge(t, s, r)
	r.at = "now"
	r.claimAt(context.Background(), "now")

	res, body := completeTokenMFA(t, s, pending, secret)
	if res.StatusCode != http.StatusUnauthorized || body.AccessToken != "" {
		t.Errorf("/token/mfa = %d %+v, want 401 and no tokens", res.StatusCode, body)
	}
	r.assertLateRefreshTokensRevoked(t)
}

func TestTokenMFA_ClaimLandingWhileTheCodeIsCheckedGetsNoTokens(t *testing.T) {
	s, r := newClaimRaceStack(t, newMFAPlugin(t))
	pending, secret := openTOTPChallenge(t, s, r)
	r.at = "GetTOTPByUserID"

	res, body := completeTokenMFA(t, s, pending, secret)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized || body.AccessToken != "" {
		t.Errorf("/token/mfa = %d %+v, want 401 and no tokens", res.StatusCode, body)
	}
	if !strings.Contains(body.Detail, "invalid mfa code or pending session") {
		t.Errorf("/token/mfa refused with %q, want the answer it gives a wrong code", body.Detail)
	}
	r.assertLateRefreshTokensRevoked(t)
}
