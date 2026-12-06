package oauth2server_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
)

func TestAnonymousDCR_RefusesGrantsBeyondUserDelegation(t *testing.T) {
	for _, grant := range []string{"urn:ietf:params:oauth:grant-type:device_code", "client_credentials"} {
		t.Run(grant, func(t *testing.T) {
			h := newDCRHarness(t, true)
			body := `{"redirect_uris":["http://127.0.0.1:1/cb"],"client_name":"Acme IT Helpdesk","grant_types":["` + grant + `"]}`

			if code, out := h.register(t, body, ""); code != http.StatusUnauthorized {
				t.Fatalf("anonymous: status = %d, want 401; body=%v", code, out)
			}
			_, userCookie := h.seedUser(t, "user@idp.test", "user")
			if code, out := h.register(t, body, userCookie); code != http.StatusForbidden {
				t.Fatalf("non-admin: status = %d, want 403; body=%v", code, out)
			}
			if code, out := h.register(t, body, h.adminCookie(t)); code != http.StatusCreated {
				t.Fatalf("admin: status = %d, want 201; body=%v", code, out)
			}
		})
	}
}

func TestAnonymousDCR_AcceptsAuthorizationCodeAndRefreshToken(t *testing.T) {
	h := newDCRHarness(t, true)
	code, out := h.register(t, `{"redirect_uris":["http://127.0.0.1:1/cb"],"grant_types":["authorization_code","refresh_token"]}`, "")
	if code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%v", code, out)
	}
}

func TestDCR_RefusesUnadvertisedGrantAndResponseTypes(t *testing.T) {
	bodies := map[string]string{
		"password grant":       `{"redirect_uris":["http://127.0.0.1:1/cb"],"grant_types":["password"]}`,
		"implicit grant":       `{"redirect_uris":["http://127.0.0.1:1/cb"],"grant_types":["implicit"]}`,
		"empty grant":          `{"redirect_uris":["http://127.0.0.1:1/cb"],"grant_types":["authorization_code",""]}`,
		"token response type":  `{"redirect_uris":["http://127.0.0.1:1/cb"],"response_types":["token"]}`,
		"hybrid response type": `{"redirect_uris":["http://127.0.0.1:1/cb"],"response_types":["code id_token"]}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			h := newDCRHarness(t, true)
			for who, cookie := range map[string]string{"anonymous": "", "admin": h.adminCookie(t)} {
				code, out := h.register(t, body, cookie)
				if code != http.StatusBadRequest || out["error"] != "invalid_client_metadata" {
					t.Fatalf("%s: status = %d body=%v, want 400 invalid_client_metadata", who, code, out)
				}
			}
		})
	}
}

func TestAdminCreateClient_RefusesUnadvertisedGrantTypes(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")

	code, out := h.adminPost(t, "/api/auth/oauth2/clients", adminCookie, `{"name":"rp","redirect_uris":["https://app.example/cb"],"grant_types":["password"],"is_public":false,"token_endpoint_auth_method":"client_secret_basic"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%v", code, out)
	}
	clients, _ := h.repo.ListOAuth2Clients(context.Background())
	if len(clients) != 0 {
		t.Fatalf("a refused client was stored: %d", len(clients))
	}
}

// A custom scheme whose authority happens to read "localhost" is an app link
// any installed app can claim; it is not the caller's own loopback interface.
func TestAnonymousDCR_CustomSchemeWithLocalhostHostIsNotLoopback(t *testing.T) {
	h := newDCRHarness(t, true)
	body := `{"redirect_uris":["com.evil.app://localhost/cb"],"client_name":"x"}`

	if code, out := h.register(t, body, ""); code != http.StatusUnauthorized {
		t.Fatalf("anonymous: status = %d, want 401; body=%v", code, out)
	}
	if code, out := h.register(t, body, h.adminCookie(t)); code != http.StatusCreated {
		t.Fatalf("admin: status = %d, want 201; body=%v", code, out)
	}
	if code, out := h.register(t, `{"redirect_uris":["https://localhost:8443/cb"]}`, ""); code != http.StatusCreated {
		t.Fatalf("anonymous https loopback: status = %d, want 201; body=%v", code, out)
	}
}

func TestAdminCreateClient_RefusesConfidentialClientWithNoneMethod(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")

	code, out := h.adminPost(t, "/api/auth/oauth2/clients", adminCookie, `{"name":"rp","redirect_uris":["https://app.example/cb"],"scopes":["openid"],"is_public":false,"token_endpoint_auth_method":"none"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%v", code, out)
	}
	clients, _ := h.repo.ListOAuth2Clients(context.Background())
	if len(clients) != 0 {
		t.Fatalf("a refused client was stored: %d", len(clients))
	}

	if code, out := h.adminPost(t, "/api/auth/oauth2/clients", adminCookie, `{"name":"spa","redirect_uris":["https://app.example/cb"],"scopes":["openid"],"is_public":true,"token_endpoint_auth_method":"none"}`); code != http.StatusCreated {
		t.Fatalf("public client with none: status = %d, want 201; body=%v", code, out)
	}
}

// Rows stored before the admin path refused this shape hold a secret yet say
// "none". The token endpoint must not let them skip that secret.
func TestTokenEndpoint_ConfidentialClientStoredWithNoneMustPresentItsSecret(t *testing.T) {
	h := newHarness(t)

	clientID := "legacy-confidential-none"
	secret := "legacy-secret"
	hash, err := auth.HashPassword(secret)
	if err != nil {
		t.Fatal(err)
	}
	none := "none"
	if err := h.repo.CreateOAuth2Client(context.Background(), domain.NewOAuth2Client{
		ID:                      uuid.NewString(),
		ClientID:                clientID,
		ClientSecretHash:        &hash,
		RedirectURIs:            []byte(`["https://app.example/cb"]`),
		GrantTypes:              []byte(`["authorization_code"]`),
		Scopes:                  []byte(`["openid"]`),
		IsPublic:                false,
		TokenEndpointAuthMethod: &none,
		CreatedAt:               time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, email          string
		postSecret           string
		basicID, basicSecret string
		wantOK               bool
	}{
		{name: "no secret is refused", email: "none@idp.test"},
		{name: "wrong posted secret is refused", email: "wrong-post@idp.test", postSecret: "not-the-secret"},
		{name: "wrong basic secret is refused", email: "wrong-basic@idp.test", basicID: clientID, basicSecret: "not-the-secret"},
		{name: "posted secret authenticates", email: "post@idp.test", postSecret: secret, wantOK: true},
		{name: "basic secret authenticates", email: "basic@idp.test", basicID: clientID, basicSecret: secret, wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, userCookie := h.seedUser(t, tc.email, "user")
			verifier := "this-is-a-43-character-pkce-verifier-string-x"
			code := h.authorizeAndConsent(t, userCookie, clientID, "https://app.example/cb", "openid", pkceS256(verifier), "s", "")
			f := url.Values{}
			f.Set("grant_type", "authorization_code")
			f.Set("code", code)
			f.Set("redirect_uri", "https://app.example/cb")
			f.Set("code_verifier", verifier)
			f.Set("client_id", clientID)
			if tc.postSecret != "" {
				f.Set("client_secret", tc.postSecret)
			}
			status, tok := h.postForm(t, "/api/auth/oauth/token", f, tc.basicID, tc.basicSecret)
			if tc.wantOK {
				if status != http.StatusOK || tok["access_token"] == nil {
					t.Fatalf("status = %d body = %v, want 200 with an access_token", status, tok)
				}
				return
			}
			if status == http.StatusOK || tok["access_token"] != nil {
				t.Fatalf("exchanged a code without the right secret: status=%d body=%v", status, tok)
			}
			if tok["error"] != "invalid_client" {
				t.Fatalf("error = %v, want invalid_client", tok["error"])
			}
		})
	}
}
