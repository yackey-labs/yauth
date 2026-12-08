package oauth2server_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
)

func TestIntrospect_AccessTokenIssuedBeforeAClaimReflectsInactive(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")

	body := `{"name":"introspect-claim","redirect_uris":["https://app.example/callback"],"grant_types":["authorization_code"],"scopes":["read"],"is_public":false,"token_endpoint_auth_method":"client_secret_post"}`
	clientID, clientSecret, _ := h.createClient(t, adminCookie, body)
	verifier := "introspect-claim-verifier-43-chars-here-okayx"
	code := h.authorizeAndConsent(t, userCookie, clientID, "https://app.example/callback", "read", pkceS256(verifier), "s3", "")
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", "https://app.example/callback")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code_verifier", verifier)
	status, tok := h.postForm(t, "/api/auth/oauth/token", form, "", "")
	if status != http.StatusOK {
		t.Fatalf("token: %d %v", status, tok)
	}

	iform := url.Values{}
	iform.Set("token", tok["access_token"].(string))
	iform.Set("client_id", clientID)
	iform.Set("client_secret", clientSecret)
	if status, ib := h.postForm(t, "/api/auth/oauth/introspect", iform, "", ""); status != http.StatusOK || !ib["active"].(bool) {
		t.Fatalf("expected active=true before the claim, got %d %v", status, ib)
	}

	claimedAt := time.Now().UTC()
	if _, err := h.repo.UpdateUser(context.Background(), userID, domain.UpdateUser{ClaimedAt: &claimedAt}); err != nil {
		t.Fatalf("stamp claim: %v", err)
	}

	status, ib := h.postForm(t, "/api/auth/oauth/introspect", iform, "", "")
	if status != http.StatusOK {
		t.Fatalf("introspect after the claim: %d", status)
	}
	if active, _ := ib["active"].(bool); active {
		t.Fatalf("a token issued before the claim must introspect inactive, got %v", ib)
	}
}
