package oauth2server_test

// An admin listing or fetching clients can tell how each one came to exist
// and when it was last used at the token endpoint.

import (
	"context"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/repo"
)

const machineClientBody = `{"name":"m2m","redirect_uris":[],"grant_types":["client_credentials"],"scopes":["read"],"is_public":false,"token_endpoint_auth_method":"client_secret_basic"}`

// adminClient fetches one client through GET /oauth2/clients/{id}.
func (h *harness) adminClient(t *testing.T, adminCookie, clientID string) map[string]any {
	t.Helper()
	status, body := h.adminReqJSON(t, http.MethodGet, "/api/auth/oauth2/clients/"+url.PathEscape(clientID), adminCookie, "")
	if status != http.StatusOK {
		t.Fatalf("get client %s: %d %v", clientID, status, body)
	}
	return body
}

// listedClient finds clientID in GET /oauth2/clients.
func (h *harness) listedClient(t *testing.T, adminCookie, clientID string) map[string]any {
	t.Helper()
	status, body := h.adminReqJSON(t, http.MethodGet, "/api/auth/oauth2/clients", adminCookie, "")
	if status != http.StatusOK {
		t.Fatalf("list clients: %d %v", status, body)
	}
	items, _ := body["items"].([]any)
	for _, it := range items {
		c, _ := it.(map[string]any)
		if c["client_id"] == clientID {
			return c
		}
	}
	t.Fatalf("client %s not listed in %v", clientID, items)
	return nil
}

func (h *harness) clientCredentialsToken(t *testing.T, clientID, secret string) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if status, body := h.postForm(t, "/api/auth/oauth/token", form, clientID, secret); status != http.StatusOK {
		t.Fatalf("client_credentials: %d %v", status, body)
	}
}

func TestAdminClientList_AdminCreatedClientIsRegistered(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, admin, machineClientBody)

	if got := h.adminClient(t, admin, clientID)["source"]; got != "registered" {
		t.Fatalf("GET source = %v, want registered", got)
	}
	if got := h.listedClient(t, admin, clientID)["source"]; got != "registered" {
		t.Fatalf("list source = %v, want registered", got)
	}
}

func TestAdminClientList_DynamicallyRegisteredClientSaysSo(t *testing.T) {
	h := newDCRHarness(t, true)
	admin := h.adminCookie(t)

	anonStatus, anon := h.register(t, `{"redirect_uris":["http://127.0.0.1:53517/cb"],"token_endpoint_auth_method":"none"}`, "")
	if anonStatus != http.StatusCreated {
		t.Fatalf("anonymous register: %d %v", anonStatus, anon)
	}
	adminStatus, byAdmin := h.register(t, `{"redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"none"}`, admin)
	if adminStatus != http.StatusCreated {
		t.Fatalf("admin register: %d %v", adminStatus, byAdmin)
	}

	hh := &harness{srv: h.srv, repo: h.repo}
	for _, reg := range []map[string]any{anon, byAdmin} {
		id, _ := reg["client_id"].(string)
		if got := hh.adminClient(t, admin, id)["source"]; got != "dynamic_registration" {
			t.Fatalf("GET source for %s = %v, want dynamic_registration", id, got)
		}
		if got := hh.listedClient(t, admin, id)["source"]; got != "dynamic_registration" {
			t.Fatalf("list source for %s = %v, want dynamic_registration", id, got)
		}
	}
}

func TestAdminClientList_StatementBackedRegistrationIsDynamic(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, r := trustedDCRServer(t, []string{peer.srv.URL})
	stmt := peer.sign(t, peer.srv.URL, []string{"https://app.test/cb"})
	status, out := postRegister(t, srv, `{"software_statement":"`+stmt+`"}`)
	if status != http.StatusCreated {
		t.Fatalf("register: %d %v", status, out)
	}
	h := &harness{srv: srv, repo: r}
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	id, _ := out["client_id"].(string)
	if got := h.adminClient(t, admin, id)["source"]; got != "dynamic_registration" {
		t.Fatalf("source = %v, want dynamic_registration", got)
	}
}

func TestAdminClientList_MetadataDocumentClientKeepsItsSource(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	if got := h.adminClient(t, admin, appClientID)["source"]; got != "metadata_document" {
		t.Fatalf("source = %v, want metadata_document", got)
	}
}

func TestAdminClientList_LastUsedIsAbsentUntilFirstTokenRequest(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, secret, _ := h.createClient(t, admin, machineClientBody)

	if got, present := h.adminClient(t, admin, clientID)["last_used_at"]; present {
		t.Fatalf("a never-used client reports last_used_at = %v", got)
	}

	before := time.Now().UTC().Add(-time.Second)
	h.clientCredentialsToken(t, clientID, secret)

	for name, c := range map[string]map[string]any{
		"GET":  h.adminClient(t, admin, clientID),
		"list": h.listedClient(t, admin, clientID),
	} {
		raw, _ := c["last_used_at"].(string)
		at, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			t.Fatalf("%s last_used_at = %q: %v", name, raw, err)
		}
		if at.Before(before) || at.After(time.Now().UTC().Add(time.Second)) {
			t.Fatalf("%s last_used_at = %v, want about now", name, at)
		}
	}
}

func TestTokenEndpoint_DeviceGrantRecordsClientUse(t *testing.T) {
	h := newHarness(t)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	clientID, _, _ := h.createClient(t, admin, `{"name":"tv","grant_types":["urn:ietf:params:oauth:grant-type:device_code"],"scopes":["read"],"is_public":true}`)

	status, start := h.deviceCode(t, clientID, "read")
	if status != http.StatusOK {
		t.Fatalf("device code: %d %v", status, start)
	}
	if status, body := h.deviceApprove(t, userCookie, start["user_code"].(string)); status != http.StatusOK {
		t.Fatalf("approve: %d %v", status, body)
	}
	if status, body := h.devicePoll(t, clientID, start["device_code"].(string)); status != http.StatusOK {
		t.Fatalf("poll: %d %v", status, body)
	}

	c, err := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if c.LastUsedAt == nil {
		t.Fatal("a device_code grant left last_used_at unset")
	}
}

// touchCountingRepo counts TouchOAuth2ClientLastUsed calls.
type touchCountingRepo struct {
	repo.Repository
	touches atomic.Int32
}

func (r *touchCountingRepo) TouchOAuth2ClientLastUsed(ctx context.Context, clientID string, at time.Time) error {
	r.touches.Add(1)
	return r.Repository.TouchOAuth2ClientLastUsed(ctx, clientID, at)
}

func TestTokenEndpoint_RecordsClientUseCoarsely(t *testing.T) {
	var counting *touchCountingRepo
	h := newHarnessWrapped(t, func(r repo.Repository) repo.Repository {
		counting = &touchCountingRepo{Repository: r}
		return counting
	})
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	clientID, secret, _ := h.createClient(t, admin, machineClientBody)

	for range 5 {
		h.clientCredentialsToken(t, clientID, secret)
	}
	if n := counting.touches.Load(); n != 1 {
		t.Fatalf("five back-to-back token requests wrote last_used_at %d times, want 1", n)
	}

	stale := time.Now().UTC().Add(-2 * time.Hour)
	if err := h.repo.TouchOAuth2ClientLastUsed(context.Background(), clientID, stale); err != nil {
		t.Fatal(err)
	}
	h.clientCredentialsToken(t, clientID, secret)
	c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	if c.LastUsedAt == nil || !c.LastUsedAt.After(stale.Add(time.Hour)) {
		t.Fatalf("a token request after a stale stamp left last_used_at at %v", c.LastUsedAt)
	}
}
