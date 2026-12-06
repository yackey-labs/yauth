package oauth2server_test

// backchannel_logout_uri, set by an admin on create or PATCH, follows the same
// scheme rule as the other URI fields: https, or http to a loopback host, in
// any letter case. It carries no userinfo: the endpoint gets no credentials.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

var refusedBackchannelLogoutURIs = []string{
	"javascript:alert(document.domain)",
	"data:text/html,<script>1</script>",
	"http://rp.example/logout",
	"ftp://rp.example/logout",
	"/relative/logout",
	"https://",
	"https://rp.example/logout#frag",
	"https://user:pass@rp.example/logout",
	"http://user@localhost/logout",
}

var acceptedBackchannelLogoutURIs = []string{
	"https://rp.example/backchannel",
	"https://rp.example:8443/bcl?tenant=a",
	"http://localhost:8080/logout",
	"http://127.0.0.1/logout",
	"http://[::1]:9000/logout",
	"http://LocalHost:8080/logout",
}

func TestCreateClient_BackchannelLogoutURIMustBeHTTPSOrLoopback(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")

	for _, uri := range refusedBackchannelLogoutURIs {
		body, _ := json.Marshal(map[string]any{
			"name": "rp", "redirect_uris": []string{"https://rp.example/cb"}, "grant_types": []string{"authorization_code"},
			"scopes": []string{"openid"}, "backchannel_logout_uri": uri,
		})
		status, out := h.adminPost(t, "/api/auth/oauth2/clients", admin, string(body))
		if status != http.StatusBadRequest {
			t.Fatalf("create with backchannel_logout_uri %q: %d %v, want 400", uri, status, out)
		}
	}
	if clients, _ := h.repo.ListOAuth2Clients(context.Background()); len(clients) != 0 {
		t.Fatalf("refused creates stored %d clients", len(clients))
	}

	for _, uri := range acceptedBackchannelLogoutURIs {
		body, _ := json.Marshal(map[string]any{
			"name": "rp", "redirect_uris": []string{"https://rp.example/cb"}, "grant_types": []string{"authorization_code"},
			"scopes": []string{"openid"}, "backchannel_logout_uri": uri,
		})
		status, out := h.adminPost(t, "/api/auth/oauth2/clients", admin, string(body))
		if status != http.StatusCreated {
			t.Fatalf("create with backchannel_logout_uri %q: %d %v, want 201", uri, status, out)
		}
		if c, _ := out["client"].(map[string]any); c["backchannel_logout_uri"] != uri {
			t.Fatalf("stored backchannel_logout_uri = %v, want %q", c["backchannel_logout_uri"], uri)
		}
	}
}

func TestPatchClient_BackchannelLogoutURIMustBeHTTPSOrLoopback(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, `{"name":"rp","redirect_uris":["https://rp.example/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"backchannel_logout_uri":"https://rp.example/bcl"}`)
	path := "/api/auth/oauth2/clients/" + clientID

	for _, uri := range refusedBackchannelLogoutURIs {
		body, _ := json.Marshal(map[string]any{"backchannel_logout_uri": uri, "enforce_group_assignment": true})
		if status, out := h.adminPatch(t, path, admin, string(body)); status != http.StatusBadRequest {
			t.Fatalf("patch backchannel_logout_uri %q: %d %v, want 400", uri, status, out)
		}
	}
	c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	if c.BackchannelLogoutURI == nil || *c.BackchannelLogoutURI != "https://rp.example/bcl" || c.EnforceGroupAssignment {
		t.Fatalf("refused patches wrote: backchannel_logout_uri=%v enforce=%v", c.BackchannelLogoutURI, c.EnforceGroupAssignment)
	}

	for _, uri := range acceptedBackchannelLogoutURIs {
		body, _ := json.Marshal(map[string]any{"backchannel_logout_uri": uri})
		if status, out := h.adminPatch(t, path, admin, string(body)); status != http.StatusOK || out["backchannel_logout_uri"] != uri {
			t.Fatalf("patch backchannel_logout_uri %q: %d %v", uri, status, out)
		}
	}

	status, out := h.adminPatch(t, path, admin, `{"backchannel_logout_uri":""}`)
	if status != http.StatusOK {
		t.Fatalf("clearing backchannel_logout_uri: %d %v", status, out)
	}
	if _, present := out["backchannel_logout_uri"]; present {
		t.Fatalf("an empty backchannel_logout_uri left %v", out["backchannel_logout_uri"])
	}
}
