package ssooidc

// An org-owned connection points at an IdP its org admin chose, and any
// signed-up user can be that admin; email_verified is whatever that IdP says.
// Its word on an address is only proof of ownership when the org has
// DNS-verified the address's domain.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

type squat struct {
	user        domain.User
	sessionHash string
}

// registerSquat leaves the state of someone who registered the address with a
// password, never verified it, signed in and added a passkey.
func registerSquat(t *testing.T, r repo.Repository, email string) squat {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	u, err := r.CreateUser(ctx, domain.NewUser{ID: uuid.NewString(), Email: email, Role: "user", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("squatter-chosen-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.UpsertPassword(ctx, domain.NewPassword{UserID: u.ID, PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	if err := r.CreateSession(ctx, domain.NewSession{ID: uuid.NewString(), UserID: u.ID, TokenHash: "squatter-session", ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := r.CreatePasskey(ctx, domain.NewWebauthnCredential{ID: uuid.NewString(), UserID: u.ID, Name: "squatter", Credential: []byte(`{}`), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	return squat{user: u, sessionHash: "squatter-session"}
}

func TestSsoCallback_OrgWithoutVerifiedDomainCannotCreateAnAccountForTheAddress(t *testing.T) {
	const email = "newcomer@corp.example"
	_, srv, r, _, idp := setupForLogin(t)
	idp.overrideEmail = email
	idp.overrideExtraSub = "newcomer-sub"

	state, nonce := beginLogin(t, srv, "acme")
	idp.overrideNonce = nonce
	resp := callback(t, srv, state)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d %s; want 403", resp.StatusCode, body)
	}
	if n := accountsHolding(t, r, email); n != 0 {
		t.Fatalf("an org that has not verified corp.example created %d account(s) for %s", n, email)
	}
}

func TestSsoCallback_GlobalConnectionStillCreatesAnAccountForAnyAddress(t *testing.T) {
	const email = "anyone@elsewhere.example"
	p, srv, r, _, idp := setupForLogin(t)
	globalConn, err := SeedConnection(context.Background(), r, p.cfg.EncryptionKey, SeedConnectionInput{
		Name: "Global IdP", JitProvisioningEnabled: true,
		OIDC: OidcConnectionConfig{DiscoveryURL: idp.issuer + "/.well-known/openid-configuration", ClientID: "rp-1", ClientSecret: "rp-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	idp.overrideEmail = email
	idp.overrideExtraSub = "anyone-sub"

	state, nonce := beginLoginConn(t, srv, globalConn.ID)
	idp.overrideNonce = nonce
	resp := callback(t, srv, state)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d %s; want 200 from an install-wide connection", resp.StatusCode, body)
	}
	if n := accountsHolding(t, r, email); n != 1 {
		t.Fatalf("want one account for %s; got %d", email, n)
	}
}

func TestSsoCallback_AdoptingAnUnverifiedAccountRemovesWhatTheSquatterSetUp(t *testing.T) {
	const email = "victim@corp.example"
	_, srv, r, conn, idp := setupForLogin(t)
	verifyDomainFor(t, r, conn.OrganizationID, "corp.example")
	sq := registerSquat(t, r, email)
	ctx := context.Background()
	idp.overrideEmail = email
	idp.overrideExtraSub = "owner-sub"

	state, nonce := beginLogin(t, srv, "acme")
	idp.overrideNonce = nonce
	resp := callback(t, srv, state)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d %s; want 200 (the address owner is let in)", resp.StatusCode, body)
	}
	if u, _ := r.GetUserByID(ctx, sq.user.ID); u == nil || !u.EmailVerified {
		t.Fatalf("adopted account must be marked verified; got %+v", u)
	}
	if _, err := r.GetPasswordByUserID(ctx, sq.user.ID); !errors.Is(err, yautherr.ErrNotFound) {
		t.Errorf("the squatter's password survived adoption (err=%v)", err)
	}
	if s, _ := r.GetSessionByTokenHash(ctx, sq.sessionHash); s != nil {
		t.Errorf("the squatter's session survived adoption")
	}
	if pks, _ := r.GetPasskeysByUserID(ctx, sq.user.ID); len(pks) != 0 {
		t.Errorf("the squatter's passkey survived adoption")
	}
	if ident := ssoLinkFor(t, r, idp, "owner-sub"); ident == nil || ident.UserID != sq.user.ID {
		t.Errorf("the owner's IdP subject was not linked to the account: %+v", ident)
	}
}

func TestSsoCallback_OrgWithoutVerifiedDomainCannotAdoptAnUnverifiedMember(t *testing.T) {
	const email = "victim@corp.example"
	_, srv, r, conn, idp := setupForLogin(t)
	sq := registerSquat(t, r, email)
	joinOrg(t, r, conn.OrganizationID, sq.user.ID)
	idp.overrideEmail = email
	idp.overrideExtraSub = "self-service-sub"

	state, nonce := beginLogin(t, srv, "acme")
	idp.overrideNonce = nonce
	resp := callback(t, srv, state)
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d %s; want 403", resp.StatusCode, body)
	}
	if ident := ssoLinkFor(t, r, idp, "self-service-sub"); ident != nil {
		t.Fatalf("the account was linked to an IdP that cannot vouch for its address")
	}
	if u, _ := r.GetUserByID(context.Background(), sq.user.ID); u == nil || u.EmailVerified {
		t.Fatalf("the account must stay unverified; got %+v", u)
	}
}
