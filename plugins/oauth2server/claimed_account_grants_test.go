package oauth2server_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
)

const claimRedirect = "https://app.example/callback"

// seedRegistrant creates an account whose address was never proved, signed in
// as whoever registered it.
func (h *harness) seedRegistrant(t *testing.T, email string) (id, cookie string) {
	t.Helper()
	id, cookie = h.seedUser(t, email, "user")
	unverified := false
	if _, err := h.repo.UpdateUser(context.Background(), id, domain.UpdateUser{EmailVerified: &unverified}); err != nil {
		t.Fatalf("unverify: %v", err)
	}
	return id, cookie
}

// claimByTakeover has the mailbox owner take the account over, as a password
// reset, magic link or vouching sign-in does, and returns a session for them.
func (h *harness) claimByTakeover(t *testing.T, userID string) (ownerCookie string) {
	t.Helper()
	ctx := context.Background()
	u, err := h.repo.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := auth.ClaimUnverifiedAccount(ctx, h.repo, u, auth.InboxProofTakeover); err != nil || !claimed {
		t.Fatalf("claim = (%v, %v); want (true, nil)", claimed, err)
	}
	raw, _, err := auth.IssueSession(ctx, h.repo, userID, nil, nil, time.Hour)
	if err != nil {
		t.Fatalf("issue owner session: %v", err)
	}
	return raw
}

func (h *harness) codeClient(t *testing.T, adminCookie string) (clientID, clientSecret string) {
	t.Helper()
	clientID, clientSecret, _ = h.createClient(t, adminCookie, `{"name":"claimed-account","redirect_uris":["`+claimRedirect+`"],"grant_types":["authorization_code","urn:ietf:params:oauth:grant-type:device_code"],"scopes":["openid","read"],"is_public":false,"token_endpoint_auth_method":"client_secret_post"}`)
	return clientID, clientSecret
}

func (h *harness) redeemCode(t *testing.T, clientID, clientSecret, code, verifier string) (int, map[string]any) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", claimRedirect)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code_verifier", verifier)
	return h.postForm(t, "/api/auth/oauth/token", form, "", "")
}

func TestAuthorizationCodeMintedBeforeATakeoverClaimIsRefused(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, clientSecret := h.codeClient(t, adminCookie)
	userID, registrantCookie := h.seedRegistrant(t, "victim@idp.test")

	verifier := "registrant-code-verifier-43-chars-long-okayx"
	code := h.authorizeAndConsent(t, registrantCookie, clientID, claimRedirect, "openid read", pkceS256(verifier), "s", "")
	h.claimByTakeover(t, userID)

	status, body := h.redeemCode(t, clientID, clientSecret, code, verifier)
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("a code minted before the claim must not turn into tokens; got %d %v", status, body)
	}
}

func TestDeviceApprovalGivenBeforeATakeoverClaimIsRefused(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, clientSecret := h.codeClient(t, adminCookie)
	userID, registrantCookie := h.seedRegistrant(t, "victim@idp.test")

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("scope", "openid read")
	status, da := h.postForm(t, "/api/auth/oauth/device/code", form, "", "")
	if status != http.StatusOK {
		t.Fatalf("device/code: %d %v", status, da)
	}
	if status, body := h.deviceApprove(t, registrantCookie, da["user_code"].(string)); status != http.StatusOK {
		t.Fatalf("registrant approves: %d %v", status, body)
	}
	h.claimByTakeover(t, userID)

	poll := url.Values{}
	poll.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	poll.Set("device_code", da["device_code"].(string))
	poll.Set("client_id", clientID)
	poll.Set("client_secret", clientSecret)
	status, body := h.postForm(t, "/api/auth/oauth/token", poll, "", "")
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("a device approval from before the claim must not turn into tokens; got %d %v", status, body)
	}
}

func TestConsentGivenBeforeATakeoverClaimIsAskedForAgain(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _ := h.codeClient(t, adminCookie)
	userID, registrantCookie := h.seedRegistrant(t, "victim@idp.test")
	challenge := pkceS256("consent-claim-verifier-43-chars-long-okayxx")

	h.authorizeAndConsent(t, registrantCookie, clientID, claimRedirect, "openid read", challenge, "s", "")
	if _, body := h.getAuthorize(t, registrantCookie, clientID, challenge); body["redirect_url"] == nil {
		t.Fatalf("precondition: a remembered consent skips the prompt; got %v", body)
	}
	ownerCookie := h.claimByTakeover(t, userID)

	status, body := h.getAuthorize(t, ownerCookie, clientID, challenge)
	if status != http.StatusOK || body["request_id"] == nil || body["redirect_url"] != nil {
		t.Fatalf("the owner must be asked before a client the registrant approved gets a code; got %d %v", status, body)
	}
}

func TestOwnersFirstAccessTokenAfterATakeoverClaimIsActive(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, clientSecret := h.codeClient(t, adminCookie)
	userID, _ := h.seedRegistrant(t, "victim@idp.test")

	ownerCookie := h.claimByTakeover(t, userID)
	verifier := "owner-first-token-verifier-43-chars-long-ok"
	code := h.authorizeAndConsent(t, ownerCookie, clientID, claimRedirect, "openid read", pkceS256(verifier), "s", "")
	status, tok := h.redeemCode(t, clientID, clientSecret, code, verifier)
	if status != http.StatusOK {
		t.Fatalf("owner's code exchange: %d %v", status, tok)
	}

	iform := url.Values{}
	iform.Set("token", tok["access_token"].(string))
	iform.Set("client_id", clientID)
	iform.Set("client_secret", clientSecret)
	status, ib := h.postForm(t, "/api/auth/oauth/introspect", iform, "", "")
	if status != http.StatusOK || ib["active"] != true {
		t.Fatalf("a token issued to the owner right after the claim must be active; got %d %v", status, ib)
	}
}
