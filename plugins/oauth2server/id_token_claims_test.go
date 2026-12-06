package oauth2server_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

const claimsTestVerifier = "id-token-claims-verifier-43-characters-long-x"

// confidentialClient registers a confidential authorization_code client
// allowed the given scopes and returns its id and secret.
func (h *harness) confidentialClient(t *testing.T, adminCookie, redirectURI, scopesJSON string) (string, string) {
	t.Helper()
	cid, secret, _ := h.createClient(t, adminCookie, `{"name":"rp","redirect_uris":["`+redirectURI+`"],"grant_types":["authorization_code","refresh_token"],"scopes":`+scopesJSON+`,"is_public":false,"token_endpoint_auth_method":"client_secret_post"}`)
	return cid, secret
}

// exchangeForm is the authorization_code token request for code.
func exchangeForm(code, redirectURI, clientID, secret, verifier string) url.Values {
	f := url.Values{}
	f.Set("grant_type", "authorization_code")
	f.Set("code", code)
	f.Set("redirect_uri", redirectURI)
	f.Set("code_verifier", verifier)
	f.Set("client_id", clientID)
	f.Set("client_secret", secret)
	return f
}

// idTokenClaimsForScope runs a full authorization-code flow granting scope and
// returns the unverified claims of the id_token it mints.
func idTokenClaimsForScope(t *testing.T, scope string) jwt.MapClaims {
	t.Helper()
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid","email","profile"]`)

	code := h.authorizeAndConsent(t, userCookie, cid, redirect, scope, pkceS256(claimsTestVerifier), "s", "")
	status, tok := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, redirect, cid, secret, claimsTestVerifier), "", "")
	if status != http.StatusOK {
		t.Fatalf("token: %d %v", status, tok)
	}
	raw, _ := tok["id_token"].(string)
	if raw == "" {
		t.Fatalf("no id_token: %v", tok)
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		t.Fatalf("parse id_token: %v", err)
	}
	return claims
}

func TestIDToken_OpenIDAloneCarriesNoEmailOrName(t *testing.T) {
	claims := idTokenClaimsForScope(t, "openid")
	for _, c := range []string{"email", "email_verified", "name"} {
		if v, ok := claims[c]; ok {
			t.Errorf("id_token for scope openid carries %s=%v", c, v)
		}
	}
	if claims["sub"] == nil {
		t.Error("id_token lost its sub")
	}
}

func TestIDToken_EmailScopeAddsEmailClaimsOnly(t *testing.T) {
	claims := idTokenClaimsForScope(t, "openid email")
	if claims["email"] != "alice@idp.test" {
		t.Errorf("email = %v, want alice@idp.test", claims["email"])
	}
	if claims["email_verified"] != true {
		t.Errorf("email_verified = %v, want true", claims["email_verified"])
	}
	if v, ok := claims["name"]; ok {
		t.Errorf("name=%v present without the profile scope", v)
	}
}

func TestIDToken_ProfileScopeAddsNameOnly(t *testing.T) {
	claims := idTokenClaimsForScope(t, "openid profile")
	if claims["name"] != "alice" {
		t.Errorf("name = %v, want alice", claims["name"])
	}
	for _, c := range []string{"email", "email_verified"} {
		if v, ok := claims[c]; ok {
			t.Errorf("%s=%v present without the email scope", c, v)
		}
	}
}
