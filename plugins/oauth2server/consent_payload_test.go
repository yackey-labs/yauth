package oauth2server_test

// The consent payload carries what a host needs to render the prompt: the
// app's name and logo, and who is signed in.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/domain"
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

// seedUnvettedDynamicClient writes a dynamically registered client that holds
// a logo nobody vouched for, as an anonymous registration from before launch
// metadata needed vetting would.
func seedUnvettedDynamicClient(t *testing.T, h *harness, logoURI string) string {
	t.Helper()
	clientID := "dcr-" + uuid.NewString()[:8]
	name := "Unvetted"
	method := "none"
	ru, _ := json.Marshal([]string{"https://app.example/callback"})
	gt, _ := json.Marshal([]string{"authorization_code"})
	sc, _ := json.Marshal([]string{"openid", "read"})
	if err := h.repo.CreateOAuth2Client(context.Background(), domain.NewOAuth2Client{
		ID:                      uuid.NewString(),
		ClientID:                clientID,
		RedirectURIs:            ru,
		ClientName:              &name,
		GrantTypes:              gt,
		Scopes:                  sc,
		IsPublic:                true,
		TokenEndpointAuthMethod: &method,
		CreatedAt:               time.Now().UTC(),
		DynamicallyRegistered:   true,
		LogoURI:                 &logoURI,
	}); err != nil {
		t.Fatalf("seed client: %v", err)
	}
	return clientID
}

func TestConsentPayload_HidesLogoNobodyVouchedFor(t *testing.T) {
	h := newHarness(t)
	_, alice := h.seedUser(t, "alice@idp.test", "user")
	clientID := seedUnvettedDynamicClient(t, h, "https://attacker.example/bank-logo.png")

	status, body := h.getAuthorize(t, alice, clientID, pkceS256(editVerifier))
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	if v, present := client["logo_uri"]; present {
		t.Fatalf("consent shows an unvetted logo: %v", v)
	}
}

func TestConsentPayload_ShowsLogoOnceAnAdminSetsIt(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, alice := h.seedUser(t, "alice@idp.test", "user")
	clientID := seedUnvettedDynamicClient(t, h, "https://attacker.example/bank-logo.png")

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"logo_uri":"https://app.example/logo.png"}`); st != http.StatusOK {
		t.Fatalf("set logo: %d %v", st, out)
	}
	status, body := h.getAuthorize(t, alice, clientID, pkceS256(editVerifier))
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	if client["logo_uri"] != "https://app.example/logo.png" {
		t.Fatalf("consent logo_uri = %v, want the admin's", client["logo_uri"])
	}
}

func TestConsentPayload_EditingAnotherLaunchFieldDoesNotVouchForTheStoredLogo(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, alice := h.seedUser(t, "alice@idp.test", "user")
	clientID := seedUnvettedDynamicClient(t, h, "https://attacker.example/bank-logo.png")

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"client_uri":""}`); st != http.StatusOK {
		t.Fatalf("clear client_uri: %d %v", st, out)
	}
	status, body := h.getAuthorize(t, alice, clientID, pkceS256(editVerifier))
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	if v, present := client["logo_uri"]; present {
		t.Fatalf("consent shows the logo nobody vouched for: %v", v)
	}
	if stored, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID); stored == nil || stored.LogoURI != nil {
		t.Fatalf("stored logo after the edit = %v, want it cleared", stored)
	}
}

func TestConsentPayload_EditingAnotherLaunchFieldKeepsAVouchedLogo(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, alice := h.seedUser(t, "alice@idp.test", "user")
	clientID, _, _ := h.createClient(t, admin, `{"name":"Branded","redirect_uris":["https://app.example/callback"],"grant_types":["authorization_code"],"scopes":["openid","read"],"is_public":true,"logo_uri":"https://app.example/logo.png"}`)

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"client_uri":"https://app.example"}`); st != http.StatusOK {
		t.Fatalf("set client_uri: %d %v", st, out)
	}
	status, body := h.getAuthorize(t, alice, clientID, pkceS256(editVerifier))
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	if client["logo_uri"] != "https://app.example/logo.png" {
		t.Fatalf("consent logo_uri = %v, want the admin's logo kept", client["logo_uri"])
	}
}
