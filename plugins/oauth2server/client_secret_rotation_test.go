package oauth2server_test

// An admin can replace a confidential client's secret. The new secret is shown
// once and the old one stops working at once; clients without a secret of
// their own are refused.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/yackey-labs/yauth/domain"
)

func rotateSecretPath(clientID string) string {
	return "/api/auth/oauth2/clients/" + url.PathEscape(clientID) + "/rotate-secret"
}

func (h *harness) clientCredentialsStatus(t *testing.T, clientID, secret string) int {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	status, _ := h.postForm(t, "/api/auth/oauth/token", form, clientID, secret)
	return status
}

func TestRotateClientSecret_NewSecretWorksAndOldOneStopsAtOnce(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, oldSecret, _ := h.createClient(t, admin, machineClientBody)

	status, body := h.adminPost(t, rotateSecretPath(clientID), admin, "")
	if status != http.StatusOK {
		t.Fatalf("rotate: %d %v", status, body)
	}
	newSecret, _ := body["client_secret"].(string)
	if newSecret == "" || newSecret == oldSecret {
		t.Fatalf("rotate returned secret %q (old %q)", newSecret, oldSecret)
	}
	if c, _ := body["client"].(map[string]any); c["client_id"] != clientID {
		t.Fatalf("rotate response names client %v, want %s", c["client_id"], clientID)
	}

	if got := h.clientCredentialsStatus(t, clientID, oldSecret); got != http.StatusUnauthorized {
		t.Fatalf("old secret after rotation: %d, want 401", got)
	}
	if got := h.clientCredentialsStatus(t, clientID, newSecret); got != http.StatusOK {
		t.Fatalf("new secret: %d, want 200", got)
	}

	if _, present := h.adminClient(t, admin, clientID)["client_secret"]; present {
		t.Fatal("GET returns the client secret after rotation")
	}
}

func TestRotateClientSecret_OldSecretCannotRefresh(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	clientID, oldSecret, _ := h.createClient(t, admin, `{"name":"web","redirect_uris":["https://app.example/callback"],"grant_types":["authorization_code","refresh_token"],"scopes":["openid","groups"],"is_public":false,"token_endpoint_auth_method":"client_secret_post"}`)
	refresh := h.grantWithRefresh(t, userCookie, clientID, oldSecret, editVerifier)

	status, body := h.adminPost(t, rotateSecretPath(clientID), admin, "")
	if status != http.StatusOK {
		t.Fatalf("rotate: %d %v", status, body)
	}
	if status, body := h.refreshGrant(t, clientID, oldSecret, refresh); status != http.StatusUnauthorized {
		t.Fatalf("refresh with the old secret: %d %v", status, body)
	}
	if status, body := h.refreshGrant(t, clientID, body["client_secret"].(string), refresh); status != http.StatusOK {
		t.Fatalf("refresh with the new secret: %d %v", status, body)
	}
}

func TestRotateClientSecret_IsAuditedWithoutTheSecret(t *testing.T) {
	h := newHarness(t)
	adminID, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	status, body := h.adminPost(t, rotateSecretPath(clientID), admin, "")
	if status != http.StatusOK {
		t.Fatalf("rotate: %d %v", status, body)
	}
	secret, _ := body["client_secret"].(string)

	logs, err := h.repo.ListAuditLog(context.Background(), domain.ListAuditFilters{EventType: stringPtr("oauth2.client.secret_rotated"), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("got %d secret_rotated rows, want 1", len(logs))
	}
	var meta map[string]any
	_ = json.Unmarshal(logs[0].Metadata, &meta)
	if meta["client_id"] != clientID || meta["admin_id"] != adminID {
		t.Fatalf("audit metadata = %v", meta)
	}
	if strings.Contains(string(logs[0].Metadata), secret) {
		t.Fatal("the audit row carries the new secret")
	}
}

func TestRotateClientSecret_RefusedForClientsWithoutASecret(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	publicID, _, _ := h.createClient(t, admin, `{"name":"spa","redirect_uris":["https://spa.example/cb"],"grant_types":["authorization_code"],"scopes":["read"],"is_public":true}`)
	_, pem := makeClientRSA(t)
	keyBody, _ := json.Marshal(map[string]any{
		"name": "pkjwt", "grant_types": []string{"client_credentials"}, "scopes": []string{"read"},
		"token_endpoint_auth_method": "private_key_jwt", "public_key_pem": pem,
	})
	keyID, _, _ := h.createClient(t, admin, string(keyBody))

	for name, id := range map[string]string{"public": publicID, "private_key_jwt": keyID} {
		before, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), id)
		status, body := h.adminPost(t, rotateSecretPath(id), admin, "")
		if status != http.StatusConflict {
			t.Fatalf("%s client: %d %v, want 409", name, status, body)
		}
		if _, present := body["client_secret"]; present {
			t.Fatalf("%s client: a refused rotation returned a secret", name)
		}
		after, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), id)
		if (before.ClientSecretHash == nil) != (after.ClientSecretHash == nil) ||
			(before.ClientSecretHash != nil && *before.ClientSecretHash != *after.ClientSecretHash) {
			t.Fatalf("%s client: a refused rotation changed the stored secret", name)
		}
	}
}

func TestRotateClientSecret_RefusedForMetadataDocumentClient(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	status, body := h.adminJSON(t, http.MethodPost, "/oauth2/clients/"+url.PathEscape(appClientID)+"/rotate-secret", admin, "")
	if status != http.StatusConflict {
		t.Fatalf("rotate: %d %v, want 409", status, body)
	}
	if detail, _ := body["detail"].(string); !strings.Contains(detail, "metadata document") {
		t.Fatalf("rotate refusal detail = %q, want it to name the metadata document", detail)
	}
	if c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), appClientID); c.ClientSecretHash != nil {
		t.Fatal("a metadata document client was given a secret")
	}
}

func TestRotateClientSecret_UnknownClientIsNotFound(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	if status, body := h.adminPost(t, rotateSecretPath("no-such-client"), admin, ""); status != http.StatusNotFound {
		t.Fatalf("rotate: %d %v, want 404", status, body)
	}
}

func TestRotateClientSecret_RequiresAdmin(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, user := h.seedUser(t, "alice@idp.test", "user")
	clientID, secret, _ := h.createClient(t, admin, machineClientBody)

	if status, _ := h.adminPost(t, rotateSecretPath(clientID), user, ""); status != http.StatusForbidden {
		t.Fatalf("non-admin rotate: %d, want 403", status)
	}
	res, err := http.Post(h.srv.URL+rotateSecretPath(clientID), "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous rotate: %d, want 401", res.StatusCode)
	}
	if got := h.clientCredentialsStatus(t, clientID, secret); got != http.StatusOK {
		t.Fatalf("the original secret stopped working after refused rotations: %d", got)
	}
}

func (h *harness) adminPostHeaders(t *testing.T, path, adminCookie, body string) (int, http.Header, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: adminCookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post %s: %v", path, err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, res.Header, out
}

func TestClientSecretResponses_AreNeverCached(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")

	status, header, body := h.adminPostHeaders(t, "/api/auth/oauth2/clients", admin, machineClientBody)
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, body)
	}
	if got := header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("create Cache-Control = %q, want no-store", got)
	}
	clientID, _ := body["client"].(map[string]any)["client_id"].(string)

	status, header, body = h.adminPostHeaders(t, rotateSecretPath(clientID), admin, "")
	if status != http.StatusOK {
		t.Fatalf("rotate: %d %v", status, body)
	}
	if got := header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("rotate Cache-Control = %q, want no-store", got)
	}
}
