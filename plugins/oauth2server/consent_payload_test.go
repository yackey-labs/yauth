package oauth2server_test

// The consent payload carries what a host needs to render the prompt: the
// app's name and logo, and who is signed in.

import (
	"net/http"
	"testing"
)

func TestConsentPayload_ShowsAppLogoAndSignedInUser(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	aliceID, alice := h.seedUser(t, "alice@idp.test", "user")
	clientID, _, _ := h.createClient(t, admin, `{"name":"Payroll","redirect_uris":["https://app.example/callback"],"grant_types":["authorization_code"],"scopes":["openid","read"],"is_public":true,"logo_uri":"https://app.example/logo.png"}`)

	status, body := h.getAuthorize(t, alice, clientID, pkceS256(editVerifier))
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	if client["name"] != "Payroll" || client["logo_uri"] != "https://app.example/logo.png" {
		t.Fatalf("consent client = %v", client)
	}
	user, _ := body["user"].(map[string]any)
	if user["id"] != aliceID || user["email"] != "alice@idp.test" || user["display_name"] != "alice" {
		t.Fatalf("consent user = %v", user)
	}
}

func TestConsentPayload_OmitsLogoTheClientDoesNotHave(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, alice := h.seedUser(t, "alice@idp.test", "user")
	clientID, _, _ := h.createClient(t, admin, `{"name":"Plain","redirect_uris":["https://app.example/callback"],"grant_types":["authorization_code"],"scopes":["openid","read"],"is_public":true}`)

	status, body := h.getAuthorize(t, alice, clientID, pkceS256(editVerifier))
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	if v, present := client["logo_uri"]; present {
		t.Fatalf("consent client carries logo_uri = %v", v)
	}
}
