package oauth2server_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// TestAuthorize_RejectsClientWithoutAuthorizationCodeGrant pins endpoint
// parity: a client registered only for device_code must not be issued an
// authorization code (or a consent row) by /authorize. Before the fix the
// token endpoint refused the code, so it was an unusable-code/consent leak
// rather than an escalation.
func TestAuthorize_RejectsClientWithoutAuthorizationCodeGrant(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	body := `{"name":"devonly","redirect_uris":["` + redirect + `"],"grant_types":["urn:ietf:params:oauth:grant-type:device_code"],"scopes":["openid"],"is_public":true,"token_endpoint_auth_method":"none"}`
	cid, _, _ := h.createClient(t, adminCookie, body)

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {cid},
		"redirect_uri":          {redirect},
		"scope":                 {"openid"},
		"code_challenge":        {pkceS256(claimsTestVerifier)},
		"code_challenge_method": {"S256"},
	}
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/auth/oauth/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: userCookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	if res.StatusCode != http.StatusBadRequest || out["error"] != "unauthorized_client" {
		t.Fatalf("/authorize for a device-only client = %d %v, want 400 unauthorized_client", res.StatusCode, out)
	}
	if _, ok := out["redirect_url"]; ok {
		t.Fatal("/authorize issued a code to a client not registered for authorization_code")
	}
}
