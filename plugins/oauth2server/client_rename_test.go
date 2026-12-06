package oauth2server_test

// An admin renames a client through PATCH /oauth2/clients/{id}. A metadata
// document client's name, redirect URIs and scopes come from its document and
// are refused.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yackey-labs/yauth/domain"
)

func TestPatchClient_RenamesClient(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	status, body := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"name":"Payroll sync"}`)
	if status != http.StatusOK || body["name"] != "Payroll sync" {
		t.Fatalf("rename: %d %v", status, body)
	}
	if got := h.adminClient(t, admin, clientID)["name"]; got != "Payroll sync" {
		t.Fatalf("GET name = %v", got)
	}
}

func TestPatchClient_RenameTrimsAndEmptyNameClears(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	if status, body := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"name":"  Spaced  "}`); status != http.StatusOK || body["name"] != "Spaced" {
		t.Fatalf("rename: %d %v", status, body)
	}
	status, body := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"name":""}`)
	if status != http.StatusOK {
		t.Fatalf("clear: %d %v", status, body)
	}
	if _, present := body["name"]; present {
		t.Fatalf("an empty name left %v", body["name"])
	}
	if c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID); c.ClientName != nil {
		t.Fatalf("stored name = %q, want none", *c.ClientName)
	}
}

func TestPatchClient_RefusesOverlongNameWithoutWriting(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	long := make([]byte, 201)
	for i := range long {
		long[i] = 'a'
	}
	body, _ := json.Marshal(map[string]any{"name": string(long), "enforce_group_assignment": true})
	if status, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, string(body)); status != http.StatusBadRequest {
		t.Fatalf("overlong name: %d %v, want 400", status, out)
	}
	c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	if c.ClientName == nil || *c.ClientName != "m2m" || c.EnforceGroupAssignment {
		t.Fatalf("a refused rename wrote: name=%v enforce=%v", c.ClientName, c.EnforceGroupAssignment)
	}
}

func TestPatchClient_RenameIsAudited(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	if status, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"name":"Renamed"}`); status != http.StatusOK {
		t.Fatalf("rename: %d %v", status, out)
	}
	logs, err := h.repo.ListAuditLog(context.Background(), domain.ListAuditFilters{EventType: stringPtr("oauth2.client.updated"), Limit: 10})
	if err != nil || len(logs) != 1 {
		t.Fatalf("updated rows = %d (%v), want 1", len(logs), err)
	}
	var meta struct {
		Changed  []string       `json:"changed"`
		Previous map[string]any `json:"previous"`
		Current  map[string]any `json:"current"`
	}
	_ = json.Unmarshal(logs[0].Metadata, &meta)
	if !slices.Equal(meta.Changed, []string{"name"}) || meta.Previous["name"] != "m2m" || meta.Current["name"] != "Renamed" {
		t.Fatalf("audit metadata = %s", logs[0].Metadata)
	}

	if status, _ := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, `{"name":"Renamed"}`); status != http.StatusOK {
		t.Fatal("same-name patch refused")
	}
	if logs, _ := h.repo.ListAuditLog(context.Background(), domain.ListAuditFilters{EventType: stringPtr("oauth2.client.updated"), Limit: 10}); len(logs) != 1 {
		t.Fatalf("an unchanged name was audited; rows = %d", len(logs))
	}
}

func TestPatchClient_RenameRequiresAdmin(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, user := h.seedUser(t, "alice@idp.test", "user")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	if status, _ := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, user, `{"name":"Mine now"}`); status != http.StatusForbidden {
		t.Fatalf("non-admin rename: %d, want 403", status)
	}
	if c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID); *c.ClientName != "m2m" {
		t.Fatalf("name = %q after a refused rename", *c.ClientName)
	}
}

func TestMetadataDocumentClient_AdminCannotEditNameRedirectsOrScopes(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)
	path := "/oauth2/clients/" + url.PathEscape(appClientID)
	before, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), appClientID)

	for _, body := range []string{
		`{"name":"Totally Legit"}`,
		`{"redirect_uris":["https://evil.example.net/cb"]}`,
		`{"scopes":["openid","admin"]}`,
		`{"name":"Totally Legit","enforce_group_assignment":true}`,
	} {
		if status, got := h.adminJSON(t, http.MethodPatch, path, admin, body); status != http.StatusConflict {
			t.Fatalf("PATCH %s: %d %v, want 409", body, status, got)
		}
	}
	after, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), appClientID)
	if *after.ClientName != *before.ClientName || string(after.RedirectURIs) != string(before.RedirectURIs) ||
		string(after.Scopes) != string(before.Scopes) || after.EnforceGroupAssignment {
		t.Fatalf("a refused edit wrote to the document client: %+v", after)
	}
}

func TestPatchClient_RefusedLaunchMetadataWritesNothing(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	body := `{"banned":true,"enforce_group_assignment":true,"name":"Renamed","logo_uri":"javascript:alert(1)"}`
	if status, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, body); status != http.StatusBadRequest {
		t.Fatalf("bad logo_uri: %d %v, want 400", status, out)
	}
	c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	if c.BannedAt != nil || c.EnforceGroupAssignment || c.ClientName == nil || *c.ClientName != "m2m" || c.LogoURI != nil {
		t.Fatalf("a refused logo_uri wrote: banned=%v enforce=%v name=%v logo=%v", c.BannedAt, c.EnforceGroupAssignment, c.ClientName, c.LogoURI)
	}
}

func TestPatchClient_RefusesNameWithControlOrFormattingCharacters(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	for _, name := range []string{"Pay\nroll", "Pay\u0007roll", "Pay\u202eroll", "Pay\u200broll"} {
		body := `{"name":"` + name + `"}`
		if status, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, body); status != http.StatusBadRequest {
			t.Fatalf("name %s: %d %v, want 400", name, status, out)
		}
	}
	if c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID); c.ClientName == nil || *c.ClientName != "m2m" {
		t.Fatalf("a refused name wrote %v", c.ClientName)
	}
}

func TestPatchClient_AcceptsANameOfExactlyTheLimit(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	name := strings.Repeat("é", 200)
	body, _ := json.Marshal(map[string]any{"name": name})
	if status, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, admin, string(body)); status != http.StatusOK || out["name"] != name {
		t.Fatalf("200-character name: %d %v", status, out)
	}
}
