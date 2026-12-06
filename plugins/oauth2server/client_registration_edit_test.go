package oauth2server_test

// An install admin can change a client's redirect_uris and scopes through
// PATCH /oauth2/clients/{id}. The new values pass the same rules registration
// applies, a refused edit writes nothing, and the change binds every later
// authorize and token request at once.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
)

const editVerifier = "client-registration-edit-verifier-43-chars-x"

// authorizeStatus performs GET /oauth/authorize and reports the status and the
// decoded body, without answering any consent prompt.
func (h *harness) authorizeStatus(t *testing.T, cookie, clientID, redirectURI, scope string) (int, map[string]any) {
	t.Helper()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {scope},
		"state":                 {"s"},
		"code_challenge":        {pkceS256(editVerifier)},
		"code_challenge_method": {"S256"},
	}
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/auth/oauth/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer res.Body.Close() //nolint:errcheck
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body
}

// storedRegistration reads a client's redirect_uris and scopes straight from
// the repo.
func (h *harness) storedRegistration(t *testing.T, clientID string) (redirectURIs, scopes []string, client *domain.OAuth2Client) {
	t.Helper()
	c, err := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	if err != nil {
		t.Fatalf("lookup client %s: %v", clientID, err)
	}
	_ = json.Unmarshal(c.RedirectURIs, &redirectURIs)
	_ = json.Unmarshal(c.Scopes, &scopes)
	return redirectURIs, scopes, c
}

// stringList converts a decoded JSON array to []string.
func stringList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, _ := it.(string)
		out = append(out, s)
	}
	return out
}

const interactiveClientBody = `{"name":"editable","redirect_uris":["https://app.example/old"],"grant_types":["authorization_code","refresh_token"],"scopes":["openid","read"],"is_public":false,"token_endpoint_auth_method":"client_secret_post"}`

func TestPatchClient_RedirectURIEditTakesEffectAtAuthorize(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)

	if st, body := h.authorizeStatus(t, userCookie, clientID, "https://app.example/old", "openid"); st != http.StatusOK {
		t.Fatalf("the registered redirect_uri must authorize before the edit: %d %v", st, body)
	}

	st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"redirect_uris":["https://app.example/new"]}`)
	if st != http.StatusOK {
		t.Fatalf("patch redirect_uris: status=%d body=%v", st, out)
	}
	if got := stringList(out["redirect_uris"]); !slices.Equal(got, []string{"https://app.example/new"}) {
		t.Fatalf("response redirect_uris = %v", got)
	}
	if got := stringList(out["scopes"]); !slices.Equal(got, []string{"openid", "read"}) {
		t.Fatalf("scopes must be untouched when absent from the body; got %v", got)
	}

	st, body := h.authorizeStatus(t, userCookie, clientID, "https://app.example/old", "openid")
	if st == http.StatusOK || body["error"] != "invalid_request" {
		t.Fatalf("the removed redirect_uri must be refused at authorize: %d %v", st, body)
	}
	if st, body := h.authorizeStatus(t, userCookie, clientID, "https://app.example/new", "openid"); st != http.StatusOK || body["request_id"] == nil {
		t.Fatalf("the new redirect_uri must authorize: %d %v", st, body)
	}
}

func TestPatchClient_ScopeEditTakesEffectAtAuthorizeAndTokenEndpoint(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")

	// client_credentials: registration is the whole grant.
	m2mID, m2mSecret, _ := h.createClient(t, adminCookie,
		`{"name":"m2m","grant_types":["client_credentials"],"scopes":["read","write"],"is_public":false,"token_endpoint_auth_method":"client_secret_basic"}`)
	ccToken := func(scope string) (int, map[string]any) {
		return h.postForm(t, "/api/auth/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, m2mID, m2mSecret)
	}
	if st, body := ccToken("write"); st != http.StatusOK {
		t.Fatalf("write must be issued before the edit: %d %v", st, body)
	}
	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+m2mID, adminCookie, `{"scopes":["read"]}`); st != http.StatusOK {
		t.Fatalf("patch scopes: %d %v", st, out)
	}
	if st, body := ccToken("write"); st != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("a removed scope must be refused at the token endpoint: %d %v", st, body)
	}
	if st, body := ccToken("read"); st != http.StatusOK {
		t.Fatalf("a kept scope must still be issued: %d %v", st, body)
	}

	// authorization_code + refresh_token: a refresh token granted "openid read"
	// before the edit cannot carry read past it.
	clientID, secret, _ := h.createClient(t, adminCookie, interactiveClientBody)
	code := h.authorizeAndConsent(t, userCookie, clientID, "https://app.example/old", "openid read", pkceS256(editVerifier), "s", "")
	st, tok := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, "https://app.example/old", clientID, secret, editVerifier), "", "")
	if st != http.StatusOK {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	refresh, _ := tok["refresh_token"].(string)

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":["openid"]}`); st != http.StatusOK {
		t.Fatalf("patch scopes: %d %v", st, out)
	}
	if got, _, _ := h.storedRegistration(t, clientID); !slices.Equal(got, []string{"https://app.example/old"}) {
		t.Fatalf("redirect_uris must be untouched when absent from the body; got %v", got)
	}

	if st, body := h.authorizeStatus(t, userCookie, clientID, "https://app.example/old", "openid read"); st == http.StatusOK || body["error"] != "invalid_scope" {
		t.Fatalf("a removed scope must be refused at authorize: %d %v", st, body)
	}

	form := url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "scope": {"openid read"},
		"client_id": {clientID}, "client_secret": {secret},
	}
	if st, body := h.postForm(t, "/api/auth/oauth/token", form, "", ""); st != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("a refresh naming a removed scope must be refused: %d %v", st, body)
	}
	form.Del("scope")
	st, body := h.postForm(t, "/api/auth/oauth/token", form, "", "")
	if st != http.StatusOK {
		t.Fatalf("a refresh that names no scope must still succeed: %d %v", st, body)
	}
	if body["scope"] != "openid" {
		t.Fatalf("a refresh that names no scope must be narrowed to the current registration; got scope=%v", body["scope"])
	}
}

func TestAuthCodeExchange_RefusesCodeIssuedBeforeRegistrationEdit(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")

	cases := []struct {
		name  string
		patch string
	}{
		{"redirect_uri removed", `{"redirect_uris":["https://app.example/new"]}`},
		{"scope removed", `{"scopes":["openid"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientID, secret, _ := h.createClient(t, adminCookie, interactiveClientBody)
			code := h.authorizeAndConsent(t, userCookie, clientID, "https://app.example/old", "openid read", pkceS256(editVerifier), "s", "")

			if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, tc.patch); st != http.StatusOK {
				t.Fatalf("patch: %d %v", st, out)
			}
			st, body := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, "https://app.example/old", clientID, secret, editVerifier), "", "")
			if st != http.StatusBadRequest || body["error"] != "invalid_grant" {
				t.Fatalf("a code issued before the edit must not be exchanged: %d %v", st, body)
			}
		})
	}

	// Positive control: an edit that keeps the code's redirect_uri and scopes
	// leaves the code redeemable.
	clientID, secret, _ := h.createClient(t, adminCookie, interactiveClientBody)
	code := h.authorizeAndConsent(t, userCookie, clientID, "https://app.example/old", "openid read", pkceS256(editVerifier), "s", "")
	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie,
		`{"redirect_uris":["https://app.example/old","https://app.example/new"],"scopes":["openid","read","write"]}`); st != http.StatusOK {
		t.Fatalf("widening patch: %d %v", st, out)
	}
	if st, body := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, "https://app.example/old", clientID, secret, editVerifier), "", ""); st != http.StatusOK {
		t.Fatalf("a widening edit must not invalidate an outstanding code: %d %v", st, body)
	}
}

func TestDeviceGrant_RefusesCodeApprovedBeforeScopeRemoval(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	deviceClient, _, _ := h.createClient(t, adminCookie,
		`{"name":"tv","grant_types":["urn:ietf:params:oauth:grant-type:device_code"],"scopes":["openid","read"],"is_public":true,"token_endpoint_auth_method":"none"}`)

	approved := func(scope string) string {
		t.Helper()
		st, da := h.deviceCode(t, deviceClient, scope)
		if st != http.StatusOK {
			t.Fatalf("device/code: %d %v", st, da)
		}
		ucode, _ := da["user_code"].(string)
		if st, b := h.deviceApprove(t, userCookie, ucode); st != http.StatusOK {
			t.Fatalf("device approve: %d %v", st, b)
		}
		dcode, _ := da["device_code"].(string)
		return dcode
	}
	withRead := approved("openid read")
	withoutRead := approved("openid")

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+deviceClient, adminCookie, `{"scopes":["openid"]}`); st != http.StatusOK {
		t.Fatalf("patch scopes: %d %v", st, out)
	}
	if st, body := h.devicePoll(t, deviceClient, withRead); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("a device code approved for a removed scope must not be redeemed: %d %v", st, body)
	}
	if st, body := h.devicePoll(t, deviceClient, withoutRead); st != http.StatusOK {
		t.Fatalf("a device code within the new registration must still be redeemed: %d %v", st, body)
	}

	// The refusal comes before the code is marked consumed, so restoring the
	// scope lets the same code redeem.
	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+deviceClient, adminCookie, `{"scopes":["openid","read"]}`); st != http.StatusOK {
		t.Fatalf("restore scopes: %d %v", st, out)
	}
	if st, body := h.devicePoll(t, deviceClient, withRead); st != http.StatusOK {
		t.Fatalf("a device code refused for a removed scope was spent by the refusal: %d %v", st, body)
	}
}

func TestPatchClient_RefusesInvalidRedirectsAndScopesWithoutWriting(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)

	cases := []struct {
		name   string
		body   string
		detail string
	}{
		{"javascript redirect", `{"redirect_uris":["` + jsRedirect + `"]}`, "javascript"},
		{"plain http to a remote host", `{"redirect_uris":["http://app.example/cb"]}`, "http"},
		{"relative redirect", `{"redirect_uris":["/cb"]}`, "absolute"},
		{"blank redirect", `{"redirect_uris":["https://app.example/cb",""]}`, "redirect_uris"},
		{"no redirects for an authorization_code client", `{"redirect_uris":[]}`, "authorization_code"},
		{"empty scope list", `{"scopes":[]}`, "scopes"},
		{"blank scope", `{"scopes":["openid",""]}`, "scope"},
		{"scope with whitespace", `{"scopes":["openid read"]}`, "scope"},
		{"valid scopes beside an invalid redirect", `{"scopes":["openid"],"redirect_uris":["` + jsRedirect + `"]}`, "javascript"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Ban rides along to prove the refusal happens before ANY write.
			body := strings.TrimSuffix(tc.body, "}") + `,"banned":true,"post_logout_redirect_uris":["https://app.example/bye"]}`
			st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, body)
			if st != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d %v", st, out)
			}
			detail, _ := out["detail"].(string)
			if !strings.Contains(strings.ToLower(detail), tc.detail) {
				t.Fatalf("400 detail %q should name the problem (%q)", detail, tc.detail)
			}
			redirects, scopes, c := h.storedRegistration(t, clientID)
			if !slices.Equal(redirects, []string{"https://app.example/old"}) || !slices.Equal(scopes, []string{"openid", "read"}) {
				t.Fatalf("a refused edit changed the registration: redirect_uris=%v scopes=%v", redirects, scopes)
			}
			if c.BannedAt != nil || strings.Contains(string(c.PostLogoutRedirectURIs), "bye") {
				t.Fatalf("a refused edit applied the other fields in the same body: banned_at=%v post_logout=%s", c.BannedAt, c.PostLogoutRedirectURIs)
			}
		})
	}
}

func TestPatchClient_RedirectEditAcceptsRegistrationShapes(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)

	st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie,
		`{"redirect_uris":["https://app.example/cb","myapp://cb","http://127.0.0.1:1234/cb"],"scopes":["openid","read","write"]}`)
	if st != http.StatusOK {
		t.Fatalf("https, native-app and loopback redirects must be accepted: %d %v", st, out)
	}
	redirects, scopes, _ := h.storedRegistration(t, clientID)
	if !slices.Equal(redirects, []string{"https://app.example/cb", "myapp://cb", "http://127.0.0.1:1234/cb"}) {
		t.Fatalf("stored redirect_uris = %v", redirects)
	}
	if !slices.Equal(scopes, []string{"openid", "read", "write"}) {
		t.Fatalf("stored scopes = %v", scopes)
	}

	// A machine client never uses a redirect, so it may hold none.
	m2mID, _, _ := h.createClient(t, adminCookie,
		`{"name":"m2m","redirect_uris":["https://app.example/unused"],"grant_types":["client_credentials"],"scopes":["read"],"is_public":false,"token_endpoint_auth_method":"client_secret_basic"}`)
	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+m2mID, adminCookie, `{"redirect_uris":[]}`); st != http.StatusOK {
		t.Fatalf("a client_credentials-only client may drop its redirect_uris: %d %v", st, out)
	}
	if redirects, _, _ := h.storedRegistration(t, m2mID); len(redirects) != 0 {
		t.Fatalf("stored redirect_uris = %v, want none", redirects)
	}
}

func TestPatchClient_RedirectAndScopeEditRequiresAdmin(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "mallory@idp.test", "user")
	clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)

	st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, userCookie,
		`{"redirect_uris":["https://evil.example/cb"],"scopes":["openid","read","admin"]}`)
	if st != http.StatusForbidden {
		t.Fatalf("a non-admin PATCH must be forbidden, got %d %v", st, out)
	}
	redirects, scopes, _ := h.storedRegistration(t, clientID)
	if !slices.Equal(redirects, []string{"https://app.example/old"}) || !slices.Equal(scopes, []string{"openid", "read"}) {
		t.Fatalf("a refused non-admin PATCH changed the registration: %v %v", redirects, scopes)
	}
}

func TestPatchClient_RedirectAndScopeEditIsAudited(t *testing.T) {
	h := newHarness(t)
	adminID, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)

	updated := func() []*domain.AuditLog {
		logs, err := h.repo.ListAuditLog(context.Background(), domain.ListAuditFilters{EventType: stringPtr("oauth2.client.updated"), Limit: 10})
		if err != nil {
			t.Fatalf("list audit: %v", err)
		}
		return logs
	}

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie,
		`{"redirect_uris":["https://app.example/new"],"scopes":["openid","read"]}`); st != http.StatusOK {
		t.Fatalf("patch: %d %v", st, out)
	}
	logs := updated()
	if len(logs) != 1 {
		t.Fatalf("expected one oauth2.client.updated row, got %d", len(logs))
	}
	var meta struct {
		ClientID string         `json:"client_id"`
		AdminID  string         `json:"admin_id"`
		Changed  []string       `json:"changed"`
		Previous map[string]any `json:"previous"`
		Current  map[string]any `json:"current"`
	}
	if err := json.Unmarshal(logs[0].Metadata, &meta); err != nil {
		t.Fatalf("decode metadata %s: %v", logs[0].Metadata, err)
	}
	if meta.ClientID != clientID || meta.AdminID != adminID {
		t.Fatalf("audit row names client=%q admin=%q, want %q %q", meta.ClientID, meta.AdminID, clientID, adminID)
	}
	if !slices.Equal(meta.Changed, []string{"redirect_uris"}) {
		t.Fatalf("changed = %v; scopes were sent unchanged and must not be listed", meta.Changed)
	}
	if got := stringList(meta.Previous["redirect_uris"]); !slices.Equal(got, []string{"https://app.example/old"}) {
		t.Fatalf("previous redirect_uris = %v", got)
	}
	if got := stringList(meta.Current["redirect_uris"]); !slices.Equal(got, []string{"https://app.example/new"}) {
		t.Fatalf("current redirect_uris = %v", got)
	}

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":["openid"]}`); st != http.StatusOK {
		t.Fatalf("patch: %d %v", st, out)
	}
	if logs := updated(); len(logs) != 2 {
		t.Fatalf("a scope edit must add a second row, got %d", len(logs))
	}

	// A refused edit and a no-op edit record nothing.
	_, _ = h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":[]}`)
	_, _ = h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":["openid"]}`)
	if logs := updated(); len(logs) != 2 {
		t.Fatalf("refused or no-op edits must not be audited; got %d rows", len(logs))
	}
}

func TestDCR_RegisteredClientCannotEditItsRedirectsOrScopes(t *testing.T) {
	h := newDCRHarness(t, true)
	status, reg := h.register(t, `{"redirect_uris":["http://127.0.0.1:53517/callback"],"token_endpoint_auth_method":"none","scope":"openid"}`, "")
	if status != http.StatusCreated {
		t.Fatalf("register: %d %v", status, reg)
	}
	clientID, _ := reg["client_id"].(string)
	regToken, _ := reg["registration_access_token"].(string)

	// yauth implements no RFC 7592 management endpoint, so the registration
	// access token opens nothing that writes a client; the admin PATCH does
	// not accept it as a credential.
	managementPath := "/api/auth/oauth/register/" + clientID
	managementEdit := `{"client_id":"` + clientID + `","redirect_uris":["https://evil.example/cb"],"scope":"openid admin"}`
	adminEdit := `{"redirect_uris":["https://evil.example/cb"],"scopes":["openid","admin"]}`
	attempts := []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPut, managementPath, managementEdit, http.StatusNotFound},
		{http.MethodPatch, managementPath, managementEdit, http.StatusNotFound},
		{http.MethodPatch, "/api/auth/oauth2/clients/" + clientID, adminEdit, http.StatusUnauthorized},
	}
	for _, a := range attempts {
		req, _ := http.NewRequest(a.method, h.srv.URL+a.path, strings.NewReader(a.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+regToken)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", a.method, a.path, err)
		}
		_ = res.Body.Close()
		if res.StatusCode != a.want {
			t.Fatalf("%s %s with the registration access token returned %d, want %d", a.method, a.path, res.StatusCode, a.want)
		}
	}

	c, err := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if strings.Contains(string(c.RedirectURIs), "evil") || strings.Contains(string(c.Scopes), "admin") {
		t.Fatalf("a dynamically registered client changed its own registration: redirect_uris=%s scopes=%s", c.RedirectURIs, c.Scopes)
	}
}

func TestConsent_RefusedWithoutRedirectOncePromptOutlivesRegistrationEdit(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")

	cases := []struct {
		name     string
		patch    string
		approved bool
	}{
		{"redirect_uri removed, approved", `{"redirect_uris":["https://app.example/new"]}`, true},
		{"redirect_uri removed, denied", `{"redirect_uris":["https://app.example/new"]}`, false},
		{"scope removed, approved", `{"scopes":["openid"]}`, true},
		{"scope removed, denied", `{"scopes":["openid"]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)
			reqID, csrf := h.pendingConsent(t, userCookie, clientID, "https://app.example/old", "openid read")

			if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, tc.patch); st != http.StatusOK {
				t.Fatalf("patch: %d %v", st, out)
			}
			status, loc := h.answerConsent(t, userCookie, reqID, csrf, tc.approved)
			if status != http.StatusBadRequest || loc != "" {
				t.Fatalf("consent opened before the edit: got %d redirecting to %q, want 400 and no redirect", status, loc)
			}
			if c, err := h.repo.GetConsentByUserAndClient(context.Background(), userID, clientID); err == nil && c != nil {
				t.Fatalf("a refused consent was persisted: scopes=%s", c.Scopes)
			}
		})
	}

	// Positive control: an edit that keeps the prompt's redirect_uri and
	// scopes leaves it answerable.
	clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)
	reqID, csrf := h.pendingConsent(t, userCookie, clientID, "https://app.example/old", "openid read")
	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie,
		`{"redirect_uris":["https://app.example/old","https://app.example/new"],"scopes":["openid","read","write"]}`); st != http.StatusOK {
		t.Fatalf("widening patch: %d %v", st, out)
	}
	status, loc := h.answerConsent(t, userCookie, reqID, csrf, true)
	if status != http.StatusOK || !strings.HasPrefix(loc, "https://app.example/old?") || queryParam(loc, "code") == "" {
		t.Fatalf("a widening edit must not invalidate an open prompt: %d %q", status, loc)
	}
}

// seedUnrecordedRefreshToken stores a refresh token shaped as rows written
// before refresh tokens recorded their grant: client stamped, no scopes.
func (h *harness) seedUnrecordedRefreshToken(t *testing.T, userID, clientID string) string {
	t.Helper()
	raw := "unrecorded-grant-refresh-" + clientID
	now := time.Now().UTC()
	if err := h.repo.CreateRefreshToken(context.Background(), domain.NewRefreshToken{
		ID:        "unrecorded-" + clientID,
		UserID:    userID,
		TokenHash: auth.HashToken(raw),
		FamilyID:  "unrecorded-family-" + clientID,
		ClientID:  &clientID,
		ExpiresAt: now.Add(24 * time.Hour),
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed refresh token: %v", err)
	}
	return raw
}

func TestRefreshGrant_UnrecordedGrantWithoutConsentIsNotWidenedByEdit(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	neverConsentedID, _ := h.seedUser(t, "bob@idp.test", "user")
	clientID, secret, _ := h.createClient(t, adminCookie, interactiveClientBody)

	// A family minted today records its grant on the row.
	code := h.authorizeAndConsent(t, userCookie, clientID, "https://app.example/old", "openid", pkceS256(editVerifier), "s", "")
	st, tok := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, "https://app.example/old", clientID, secret, editVerifier), "", "")
	if st != http.StatusOK {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	current, _ := tok["refresh_token"].(string)
	unrecorded := h.seedUnrecordedRefreshToken(t, neverConsentedID, clientID)

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":["openid","read","admin"]}`); st != http.StatusOK {
		t.Fatalf("widening patch: %d %v", st, out)
	}

	for _, scope := range []string{"", "admin"} {
		st, body := h.refreshWithScope(t, clientID, secret, unrecorded, scope)
		if st != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Fatalf("a user-backed row with no recorded grant and no consent was redeemed (scope=%q): %d %v", scope, st, body)
		}
	}

	st, body := h.refreshWithScope(t, clientID, secret, current, "")
	if st != http.StatusOK {
		t.Fatalf("a family that records its grant must still rotate: %d %v", st, body)
	}
	if body["scope"] != "openid" {
		t.Fatalf("a widening edit widened a recorded grant: scope=%v", body["scope"])
	}
}

func TestRefreshGrant_RefusedOnceEditRemovesEveryGrantedScope(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	clientID, secret, _ := h.createClient(t, adminCookie, interactiveClientBody)

	code := h.authorizeAndConsent(t, userCookie, clientID, "https://app.example/old", "read", pkceS256(editVerifier), "s", "")
	st, tok := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, "https://app.example/old", clientID, secret, editVerifier), "", "")
	if st != http.StatusOK {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	refresh, _ := tok["refresh_token"].(string)

	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":["openid"]}`); st != http.StatusOK {
		t.Fatalf("patch scopes: %d %v", st, out)
	}
	if st, body := h.refreshWithScope(t, clientID, secret, refresh, ""); st != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("a refresh whose whole grant was unregistered must be refused: %d %v", st, body)
	}

	// The refusal spends nothing: restoring the scope restores the family.
	if st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":["openid","read"]}`); st != http.StatusOK {
		t.Fatalf("restore scopes: %d %v", st, out)
	}
	if st, body := h.refreshWithScope(t, clientID, secret, refresh, ""); st != http.StatusOK || body["scope"] != "read" {
		t.Fatalf("restoring the scope must restore the refresh: %d %v", st, body)
	}
}

// seedConsent records a consent row for (user, client) with the raw scopes
// JSON given.
func (h *harness) seedConsent(t *testing.T, userID, clientID, scopes string) {
	t.Helper()
	if err := h.repo.CreateConsent(context.Background(), domain.NewConsent{
		ID: "consent-" + userID, UserID: userID, ClientID: clientID,
		Scopes: json.RawMessage(scopes), CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed consent: %v", err)
	}
}

func TestRefreshGrant_UnrecordedGrantWithEmptyConsentIsAGrantOfNothing(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	userID, _ := h.seedUser(t, "alice@idp.test", "user")
	clientID, secret, _ := h.createClient(t, adminCookie, interactiveClientBody)
	h.seedConsent(t, userID, clientID, `[]`)
	refresh := h.seedUnrecordedRefreshToken(t, userID, clientID)

	if st, body := h.refreshWithScope(t, clientID, secret, refresh, "read"); st != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("a scope beyond a grant of nothing must be refused as invalid_scope: %d %v", st, body)
	}
	st, body := h.refreshWithScope(t, clientID, secret, refresh, "")
	if st != http.StatusOK {
		t.Fatalf("a consent recorded as an empty list is a grant, so the refresh rotates: %d %v", st, body)
	}
	if scope, _ := body["scope"].(string); scope != "" {
		t.Fatalf("a grant of nothing issued scope %q", scope)
	}
}

// failingConsentReads fails consent lookups while fail is set.
type failingConsentReads struct {
	repo.Repository
	fail atomic.Bool
}

func (r *failingConsentReads) GetConsentByUserAndClient(ctx context.Context, userID, clientID string) (*domain.Consent, error) {
	if r.fail.Load() {
		return nil, errors.New("consent store unavailable")
	}
	return r.Repository.GetConsentByUserAndClient(ctx, userID, clientID)
}

func TestRefreshGrant_ConsentReadFailureIsAServerErrorAndSpendsNothing(t *testing.T) {
	reads := &failingConsentReads{}
	h := newHarnessWrapped(t, func(r repo.Repository) repo.Repository { reads.Repository = r; return reads })
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	userID, _ := h.seedUser(t, "alice@idp.test", "user")
	clientID, secret, _ := h.createClient(t, adminCookie, interactiveClientBody)
	h.seedConsent(t, userID, clientID, `["openid"]`)
	refresh := h.seedUnrecordedRefreshToken(t, userID, clientID)

	reads.fail.Store(true)
	if st, body := h.refreshWithScope(t, clientID, secret, refresh, ""); st != http.StatusInternalServerError || body["error"] != "server_error" {
		t.Fatalf("a failed consent read must be a server_error, not a refused grant: %d %v", st, body)
	}
	reads.fail.Store(false)
	if st, body := h.refreshWithScope(t, clientID, secret, refresh, ""); st != http.StatusOK || body["scope"] != "openid" {
		t.Fatalf("the refresh token must survive a failed consent read: %d %v", st, body)
	}
}

func (h *harness) refreshWithScope(t *testing.T, clientID, secret, refresh, scope string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refresh},
		"client_id": {clientID}, "client_secret": {secret},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	return h.postForm(t, "/api/auth/oauth/token", form, "", "")
}

// vanishingClientRepo reports that the redirect and scope write matched no
// client, as when the client is deleted between the edit's validation and its
// write.
type vanishingClientRepo struct {
	repo.Repository
}

func (vanishingClientRepo) SetOAuth2ClientRedirectURIsAndScopes(context.Context, string, json.RawMessage, json.RawMessage) (bool, error) {
	return false, nil
}

func TestPatchClient_RegistrationEditMatchingNoClientIsNotFoundAndUnaudited(t *testing.T) {
	h := newHarnessWrapped(t, func(r repo.Repository) repo.Repository { return vanishingClientRepo{Repository: r} })
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, adminCookie, interactiveClientBody)

	st, out := h.adminPatch(t, "/api/auth/oauth2/clients/"+clientID, adminCookie, `{"scopes":["openid"]}`)
	if st != http.StatusBadRequest {
		t.Fatalf("an edit that matched no client: got %d %v, want the not-found 400", st, out)
	}
	if detail, _ := out["detail"].(string); !strings.Contains(detail, "client not found") {
		t.Fatalf("detail %q should say the client was not found", detail)
	}
	logs, err := h.repo.ListAuditLog(context.Background(), domain.ListAuditFilters{EventType: stringPtr("oauth2.client.updated"), Limit: 10})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(logs) != 0 {
		t.Fatalf("an edit that wrote nothing was audited: %d rows", len(logs))
	}
}

func TestPatchClient_MetadataDocumentClientRedirectsAndScopesAreNotEditable(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)
	wantRedirects, wantScopes, _ := h.storedRegistration(t, appClientID)
	path := "/oauth2/clients/" + url.PathEscape(appClientID)

	for _, body := range []string{
		`{"redirect_uris":["https://evil.example.net/cb"]}`,
		`{"scopes":["openid","admin"]}`,
		`{"redirect_uris":["https://evil.example.net/cb"],"scopes":["openid","admin"],"banned":true}`,
	} {
		status, got := h.adminJSON(t, http.MethodPatch, path, admin, body)
		if status != http.StatusConflict {
			t.Fatalf("PATCH %s on a metadata document client: %d %v", body, status, got)
		}
		if detail, _ := got["detail"].(string); !strings.Contains(detail, "redirect_uris and scopes") {
			t.Fatalf("409 detail %q should name redirect_uris and scopes", detail)
		}
	}
	redirects, scopes, c := h.storedRegistration(t, appClientID)
	if !slices.Equal(redirects, wantRedirects) || !slices.Equal(scopes, wantScopes) || c.BannedAt != nil {
		t.Fatalf("a refused edit wrote to the client: redirect_uris=%v scopes=%v banned_at=%v", redirects, scopes, c.BannedAt)
	}
	if n := len(h.auditEvents(t, "oauth2.client.updated")); n != 0 {
		t.Fatalf("a refused edit was audited: %d rows", n)
	}

	registeredID, _, _ := h.createClient(t, admin, interactiveClientBody)
	status, got := h.adminJSON(t, http.MethodPatch, "/oauth2/clients/"+registeredID, admin,
		`{"redirect_uris":["https://app.example/new"],"scopes":["openid"]}`)
	if status != http.StatusOK {
		t.Fatalf("PATCH on a registered client beside a metadata document client: %d %v", status, got)
	}
	if redirects, scopes, _ := h.storedRegistration(t, registeredID); !slices.Equal(redirects, []string{"https://app.example/new"}) || !slices.Equal(scopes, []string{"openid"}) {
		t.Fatalf("registered client edit not stored: redirect_uris=%v scopes=%v", redirects, scopes)
	}
}
