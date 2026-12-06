package emailpassword_test

// A reset link and a verification link both prove the person following them
// holds the mailbox. On an account whose address was never proved, sign-in
// methods attached before that moment may belong to whoever registered the
// address, and must stop working.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
)

const preProofPassword = "registrant-pw-123"

func seedPreProofAccount(t *testing.T, r repo.Repository, email string, verified bool) domain.User {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	u, err := r.CreateUser(ctx, domain.NewUser{ID: uuid.NewString(), Email: email, EmailVerified: verified, Role: "user", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword(preProofPassword)
	if err != nil {
		t.Fatal(err)
	}
	uid := u.ID
	for _, err := range []error{
		r.UpsertPassword(ctx, domain.NewPassword{UserID: uid, PasswordHash: hash}),
		r.CreateSession(ctx, domain.NewSession{ID: uuid.NewString(), UserID: uid, TokenHash: "pre-proof-session", ExpiresAt: now.Add(time.Hour), CreatedAt: now}),
		r.CreatePasskey(ctx, domain.NewWebauthnCredential{ID: uuid.NewString(), UserID: uid, Name: "pre-proof", Credential: []byte(`{}`), CreatedAt: now}),
		r.CreateOAuthAccount(ctx, domain.NewOAuthAccount{ID: uuid.NewString(), UserID: uid, Provider: "github", ProviderUserID: "pre-proof-gh", CreatedAt: now, UpdatedAt: now}),
		r.CreateAPIKey(ctx, domain.NewAPIKey{ID: uuid.NewString(), UserID: &uid, KeyPrefix: "preproof", KeyHash: "h", Name: "pre-proof", Scopes: []byte(`[]`), CreatedAt: now, CreatedByUserID: uid}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.CreateExternalIdentity(ctx, domain.NewExternalIdentity{ID: uuid.NewString(), UserID: uid, Provider: "saml:https://self-service-idp.example/", ExternalID: email, LinkedAt: now, LastLoginAt: now}); err != nil {
		t.Fatal(err)
	}
	return u
}

type signInMethods struct{ passkeys, oauthLinks, ssoLinks, apiKeys int }

func signInMethodsOf(t *testing.T, r repo.Repository, uid string) signInMethods {
	t.Helper()
	ctx := context.Background()
	pks, _ := r.GetPasskeysByUserID(ctx, uid)
	oas, _ := r.GetOAuthAccountsByUserID(ctx, uid)
	exts, _ := r.ListExternalIdentitiesByUser(ctx, uid)
	keys, _ := r.ListAPIKeysByUserID(ctx, uid)
	return signInMethods{len(pks), len(oas), len(exts), len(keys)}
}

func TestPasswordResetClaimsAnUnverifiedAccountForTheMailboxOwner(t *testing.T) {
	const email = "victim@corp.example"
	srv, r := newRecoveryServer(t)
	u := seedPreProofAccount(t, r, email, false)

	res := postJSON(t, srv.URL+"/api/auth/reset-password", map[string]any{"token": plantResetToken(t, r, u.ID), "password": "owner-chosen-pw-1"})
	if body := drain(res); res.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d %s", res.StatusCode, body)
	}

	if got := signInMethodsOf(t, r, u.ID); got != (signInMethods{}) {
		t.Errorf("sign-in methods attached before the reset survived it: %+v", got)
	}
	if stored, _ := r.GetUserByID(context.Background(), u.ID); stored == nil || !stored.EmailVerified {
		t.Errorf("a reset proves the mailbox; the account must read verified; got %+v", stored)
	}
	login := postJSON(t, srv.URL+"/api/auth/login", map[string]any{"email": email, "password": "owner-chosen-pw-1"})
	if body := drain(login); login.StatusCode != http.StatusOK {
		t.Errorf("the owner's new password does not sign in: %d %s", login.StatusCode, body)
	}
}

func TestPasswordResetLeavesAVerifiedAccountsSignInMethodsAlone(t *testing.T) {
	const email = "owner@corp.example"
	srv, r := newRecoveryServer(t)
	u := seedPreProofAccount(t, r, email, true)
	before := signInMethodsOf(t, r, u.ID)

	res := postJSON(t, srv.URL+"/api/auth/reset-password", map[string]any{"token": plantResetToken(t, r, u.ID), "password": "owner-chosen-pw-1"})
	if body := drain(res); res.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d %s", res.StatusCode, body)
	}
	if got := signInMethodsOf(t, r, u.ID); got != before {
		t.Errorf("a verified account's sign-in methods changed on reset: before %+v after %+v", before, got)
	}
}

func TestVerifyEmailRemovesSignInMethodsAddedBeforeTheProof(t *testing.T) {
	const email = "new@corp.example"
	srv, r := newRecoveryServer(t)
	u := seedPreProofAccount(t, r, email, false)
	ctx := context.Background()
	raw, hash := mintRawToken(t)
	now := time.Now().UTC()
	if err := r.CreateEmailVerification(ctx, domain.NewEmailVerification{ID: uuid.NewString(), UserID: u.ID, TokenHash: hash, ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	res := postJSON(t, srv.URL+"/api/auth/verify-email", map[string]any{"token": raw})
	if body := drain(res); res.StatusCode != http.StatusOK {
		t.Fatalf("verify-email: %d %s", res.StatusCode, body)
	}

	if got := signInMethodsOf(t, r, u.ID); got != (signInMethods{}) {
		t.Errorf("passkeys, links and API keys attached before verification survived it: %+v", got)
	}
	if stored, _ := r.GetUserByID(ctx, u.ID); stored == nil || !stored.EmailVerified {
		t.Errorf("account must read verified; got %+v", stored)
	}
	if s, _ := r.GetSessionByTokenHash(ctx, "pre-proof-session"); s == nil {
		t.Errorf("verifying must not sign the person who registered out")
	}
	login := postJSON(t, srv.URL+"/api/auth/login", map[string]any{"email": email, "password": preProofPassword})
	if body := drain(login); login.StatusCode != http.StatusOK {
		t.Errorf("verifying must keep the registered password: %d %s", login.StatusCode, body)
	}
}
