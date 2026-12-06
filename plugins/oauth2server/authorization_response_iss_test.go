package oauth2server_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func queryParam(rawURL, name string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Query().Get(name)
}

// pendingConsent starts /authorize and returns the request_id and csrf_token
// of the consent it asks for.
func (h *harness) pendingConsent(t *testing.T, cookie, clientID, redirect, scope string) (requestID, csrf string) {
	t.Helper()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"scope":                 {scope},
		"state":                 {"st"},
		"code_challenge":        {pkceS256(claimsTestVerifier)},
		"code_challenge_method": {"S256"},
	}
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/auth/oauth/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer res.Body.Close()
	var p struct {
		CSRFToken string `json:"csrf_token"`
		RequestID string `json:"request_id"`
	}
	_ = json.NewDecoder(res.Body).Decode(&p)
	if p.RequestID == "" {
		t.Fatalf("authorize did not ask for consent: status %d", res.StatusCode)
	}
	return p.RequestID, p.CSRFToken
}

// answerConsent posts the user's answer and returns the status and redirect_url.
func (h *harness) answerConsent(t *testing.T, cookie, requestID, csrf string, approved bool) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"request_id": requestID, "csrf_token": csrf, "approved": approved})
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/api/auth/oauth2/consent", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("consent: %v", err)
	}
	defer res.Body.Close()
	var rd struct {
		RedirectURL string `json:"redirect_url"`
	}
	_ = json.NewDecoder(res.Body).Decode(&rd)
	return res.StatusCode, rd.RedirectURL
}

func TestAuthorizationResponse_SuccessCarriesIssuer(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, _ := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	reqID, csrf := h.pendingConsent(t, userCookie, cid, redirect, "openid")
	status, loc := h.answerConsent(t, userCookie, reqID, csrf, true)
	if status != http.StatusOK {
		t.Fatalf("consent: %d", status)
	}
	u, _ := url.Parse(loc)
	if u.Query().Get("code") == "" || u.Query().Get("iss") != "http://idp.test" {
		t.Fatalf("success redirect %q, want code and iss=http://idp.test", loc)
	}
}

func TestAuthorizationResponse_ErrorCarriesIssuer(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, _ := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	reqID, csrf := h.pendingConsent(t, userCookie, cid, redirect, "openid")
	_, loc := h.answerConsent(t, userCookie, reqID, csrf, false)
	u, _ := url.Parse(loc)
	if u.Query().Get("error") != "access_denied" || u.Query().Get("iss") != "http://idp.test" {
		t.Fatalf("error redirect %q, want error=access_denied and iss=http://idp.test", loc)
	}
}

func TestMetadata_AdvertisesIssuerInAuthorizationResponse(t *testing.T) {
	h := newHarness(t)
	res, err := http.Get(h.srv.URL + "/api/auth/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(res.Body).Decode(&doc)
	if doc["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("authorization_response_iss_parameter_supported = %v, want true", doc["authorization_response_iss_parameter_supported"])
	}
}
