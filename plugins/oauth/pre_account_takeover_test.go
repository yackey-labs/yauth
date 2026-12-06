package oauth_test

// Someone registers another person's address with a password and never
// verifies it. When the real owner later signs in with a provider that
// verified the address, they are let in, and nothing the squatter set up
// survives the adoption.

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugins/oauth"
)

func TestOAuthAdoptionOfAnUnverifiedAccountLocksTheSquatterOut(t *testing.T) {
	const victimEmail = "victim@corp.example"
	const squatterLogin = `{"email":"` + victimEmail + `","password":"squatter-chosen-pass-123"}`
	s := newStack(t, oauth.UserInfo{ProviderUserID: "victim-google", Email: victimEmail, EmailVerified: true})
	ctx := context.Background()

	jar, _ := cookiejar.New(nil)
	squatter := &http.Client{Jar: jar}
	res, err := squatter.Post(s.srv.URL+"/api/auth/register", "application/json", strings.NewReader(squatterLogin))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	res, err = squatter.Post(s.srv.URL+"/api/auth/login", "application/json", strings.NewReader(squatterLogin))
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("setup: squatter /login = %d %s", res.StatusCode, drainBody(res))
	}
	res.Body.Close()
	if me, err := squatter.Get(s.srv.URL + "/api/auth/session"); err != nil || me.StatusCode != http.StatusOK {
		t.Fatalf("setup: the squatter's session must work before the owner arrives (%v)", err)
	} else {
		me.Body.Close()
	}
	squatted, err := s.repo.GetUserByEmail(ctx, victimEmail)
	if err != nil || squatted == nil || squatted.EmailVerified {
		t.Fatalf("setup: want an unverified account; got %+v err=%v", squatted, err)
	}
	now := time.Now().UTC()
	uid := squatted.ID
	if err := s.repo.CreatePasskey(ctx, domain.NewWebauthnCredential{ID: "squatter-passkey", UserID: uid, Name: "squatter", Credential: []byte(`{}`), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.repo.CreateAPIKey(ctx, domain.NewAPIKey{ID: "squatter-key", UserID: &uid, KeyPrefix: "sqkey", KeyHash: "h", Name: "squatter", Scopes: []byte(`[]`), CreatedAt: now, CreatedByUserID: uid}); err != nil {
		t.Fatal(err)
	}

	cbURL, _ := followAuthorizeAndExtractCallback(t, s, "")
	cres, err := s.client.Get(cbURL)
	if err != nil {
		t.Fatal(err)
	}
	body := drainBody(cres)
	if cres.StatusCode != http.StatusOK && cres.StatusCode != http.StatusFound {
		t.Fatalf("owner's provider sign-in = %d %s; want the owner let in", cres.StatusCode, body)
	}
	link, err := s.repo.GetOAuthAccountByProviderAndProviderUserID(ctx, "fake", "victim-google")
	if err != nil || link.UserID != squatted.ID {
		t.Fatalf("the owner's provider identity was not linked to the existing account: %+v err=%v", link, err)
	}

	lres, err := squatter.Post(s.srv.URL+"/api/auth/login", "application/json", strings.NewReader(squatterLogin))
	if err != nil {
		t.Fatal(err)
	}
	if lres.StatusCode == http.StatusOK {
		t.Errorf("the squatter's password still signs in after the owner adopted the account")
	}
	lres.Body.Close()
	me, err := squatter.Get(s.srv.URL + "/api/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	if me.StatusCode == http.StatusOK {
		t.Errorf("the squatter's session still works after the owner adopted the account")
	}
	me.Body.Close()

	u, _ := s.repo.GetUserByID(ctx, squatted.ID)
	if u == nil || !u.EmailVerified {
		t.Errorf("adopted account must be marked verified; got %+v", u)
	}
	if pks, _ := s.repo.GetPasskeysByUserID(ctx, uid); len(pks) != 0 {
		t.Errorf("the squatter's passkey survived adoption")
	}
	if keys, _ := s.repo.ListAPIKeysByUserID(ctx, uid); len(keys) != 0 {
		t.Errorf("the squatter's API key survived adoption")
	}
}

func TestOAuthSignInLeavesAVerifiedAccountsCredentialsAlone(t *testing.T) {
	const email = "owner@corp.example"
	s := newStack(t, oauth.UserInfo{ProviderUserID: "owner-google", Email: email, EmailVerified: true})
	ctx := context.Background()
	now := time.Now().UTC()
	u, err := s.repo.CreateUser(ctx, domain.NewUser{ID: "owner", Email: email, EmailVerified: true, Role: "user", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.repo.UpsertPassword(ctx, domain.NewPassword{UserID: u.ID, PasswordHash: "owner-hash"}); err != nil {
		t.Fatal(err)
	}
	if err := s.repo.CreatePasskey(ctx, domain.NewWebauthnCredential{ID: "owner-passkey", UserID: u.ID, Name: "owner", Credential: []byte(`{}`), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	cbURL, _ := followAuthorizeAndExtractCallback(t, s, "")
	cres, err := s.client.Get(cbURL)
	if err != nil {
		t.Fatal(err)
	}
	if body := drainBody(cres); cres.StatusCode != http.StatusOK && cres.StatusCode != http.StatusFound {
		t.Fatalf("sign-in = %d %s", cres.StatusCode, body)
	}
	if _, err := s.repo.GetPasswordByUserID(ctx, u.ID); err != nil {
		t.Errorf("a verified account's password was removed: %v", err)
	}
	if pks, _ := s.repo.GetPasskeysByUserID(ctx, u.ID); len(pks) != 1 {
		t.Errorf("a verified account's passkey was removed")
	}
}
