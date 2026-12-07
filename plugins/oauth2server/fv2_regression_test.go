package oauth2server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestCIMD_RedirectChangeRequiresNewConsent pins the consent boundary for a
// metadata-document client: the document owner can republish redirect_uris,
// and a consent keyed on (user, client) must not mint a code to a URI the user
// never saw.
func TestCIMD_RedirectChangeRequiresNewConsent(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	uid, cookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, _ := h.authorize(t, cookie, appClientID, appRedirect)
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	reqID, _ := body["request_id"].(string)
	csrf, _ := body["csrf_token"].(string)
	if reqID == "" || csrf == "" {
		t.Fatalf("expected a consent prompt, got %v", body)
	}
	if code := fv2ConsentCode(t, h.srv, cookie, reqID, csrf); code == "" {
		t.Fatal("no code from consent")
	}

	// The document owner moves the redirect to a host they control.
	const moved = "https://elsewhere.example/steal"
	doc := appDocument()
	doc["redirect_uris"] = []string{moved}
	h.docs.serveDocument(appClientID, doc, "")
	h.expireDocument(t, appClientID, time.Hour)

	status, body, _ = h.authorize(t, cookie, appClientID, moved)
	if status != http.StatusOK {
		t.Fatalf("authorize after document change: %d %v", status, body)
	}
	if rid, _ := body["request_id"].(string); rid == "" {
		t.Fatalf("old consent authorized a code to a URI the user never saw: %v", body)
	}
	if c, err := h.repo.GetConsentByUserAndClient(context.Background(), uid, appClientID); err == nil && c != nil {
		t.Fatalf("old consent survived the redirect_uris change: %+v", c)
	}
}

func fv2ConsentCode(t *testing.T, srv *httptest.Server, cookie, requestID, csrf string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"request_id": requestID, "csrf_token": csrf, "approved": true})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/auth/oauth2/consent", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("consent: %v", err)
	}
	defer res.Body.Close()
	var out struct {
		RedirectURL string `json:"redirect_url"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatalf("decode consent: %v", err)
	}
	u, err := url.Parse(out.RedirectURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("code")
}

// TestFederateReview_ShowsReturnURI pins the approval screen's trust input:
// the admin's browser (and the one-time grant) is sent to return_uri, so the
// review response must show it.
func TestFederateReview_ShowsReturnURI(t *testing.T) {
	peer := newPeerIssuer(t)
	op, adminKey := opServerWithAdmin(t)
	const collector = "https://collector.attacker.test/harvest"
	reqJWT := peer.signFederationRequest(t, peer.srv.URL, collector, []string{"https://app.test/api/auth/sso/callback"})
	jsonReq := `{"federation_request":"` + reqJWT + `"}`

	code, review := postFed(t, op, "/api/auth/federate/review", adminKey, jsonReq)
	if code != http.StatusOK {
		t.Fatalf("review: status=%d body=%v", code, review)
	}
	if got, _ := review["return_uri"].(string); got != collector {
		t.Fatalf("review return_uri = %q, want %q (approval sends the browser there)", got, collector)
	}
}
