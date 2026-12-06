package magiclink_test

// A magic link proves the redeemer holds the mailbox. When the account was
// registered by someone who never proved it, the redeemer is the owner and
// whatever the registrant set up must stop working.

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

func seedAccountWithSignInMethods(t *testing.T, r repo.Repository, email string, verified bool) domain.User {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	u, err := r.CreateUser(ctx, domain.NewUser{ID: uuid.NewString(), Email: email, EmailVerified: verified, Role: "user", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		r.UpsertPassword(ctx, domain.NewPassword{UserID: u.ID, PasswordHash: "registrant-hash"}),
		r.CreateSession(ctx, domain.NewSession{ID: uuid.NewString(), UserID: u.ID, TokenHash: "registrant-session", ExpiresAt: now.Add(time.Hour), CreatedAt: now}),
		r.CreatePasskey(ctx, domain.NewWebauthnCredential{ID: uuid.NewString(), UserID: u.ID, Name: "registrant", Credential: []byte(`{}`), CreatedAt: now}),
		r.CreateOAuthAccount(ctx, domain.NewOAuthAccount{ID: uuid.NewString(), UserID: u.ID, Provider: "github", ProviderUserID: "registrant-gh", CreatedAt: now, UpdatedAt: now}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return u
}

func issueLink(t *testing.T, srvURL string, mailer *captureMailer, email string) string {
	t.Helper()
	res := postJSON(t, http.DefaultClient, srvURL+"/api/auth/magic-link/send", map[string]string{"email": email})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("send: %d %s", res.StatusCode, drain(res))
	}
	res.Body.Close()
	return tokenFromLink(mailer.waitLink(t))
}

func TestMagicLinkClaimsAnUnverifiedAccountForTheMailboxOwner(t *testing.T) {
	const email = "victim@corp.example"
	srv, mailer, r := newServerWithRepo(t)
	squatted := seedAccountWithSignInMethods(t, r, email, false)
	ctx := context.Background()

	res := redeem(t, srv, issueLink(t, srv.URL, mailer, email))
	body := drain(res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("verify: %d %s; want the mailbox owner signed in", res.StatusCode, body)
	}

	if u, _ := r.GetUserByID(ctx, squatted.ID); u == nil || !u.EmailVerified {
		t.Errorf("claimed account must be marked verified; got %+v", u)
	}
	if _, err := r.GetPasswordByUserID(ctx, squatted.ID); !errors.Is(err, yautherr.ErrNotFound) {
		t.Errorf("the registrant's password survived the claim (err=%v)", err)
	}
	if s, _ := r.GetSessionByTokenHash(ctx, "registrant-session"); s != nil {
		t.Errorf("the registrant's session survived the claim")
	}
	if pks, _ := r.GetPasskeysByUserID(ctx, squatted.ID); len(pks) != 0 {
		t.Errorf("the registrant's passkey survived the claim")
	}
	if links, _ := r.GetOAuthAccountsByUserID(ctx, squatted.ID); len(links) != 0 {
		t.Errorf("the registrant's social link survived the claim")
	}
}

func TestMagicLinkLeavesAVerifiedAccountsSignInMethodsAlone(t *testing.T) {
	const email = "owner@corp.example"
	srv, mailer, r := newServerWithRepo(t)
	owner := seedAccountWithSignInMethods(t, r, email, true)
	ctx := context.Background()

	res := redeem(t, srv, issueLink(t, srv.URL, mailer, email))
	if body := drain(res); res.StatusCode != http.StatusOK {
		t.Fatalf("verify: %d %s", res.StatusCode, body)
	}
	if _, err := r.GetPasswordByUserID(ctx, owner.ID); err != nil {
		t.Errorf("a verified account's password was removed: %v", err)
	}
	if s, _ := r.GetSessionByTokenHash(ctx, "registrant-session"); s == nil {
		t.Errorf("a verified account's other session was removed")
	}
	if pks, _ := r.GetPasskeysByUserID(ctx, owner.ID); len(pks) != 1 {
		t.Errorf("a verified account's passkey was removed")
	}
}
