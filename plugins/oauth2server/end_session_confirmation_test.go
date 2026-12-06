package oauth2server_test

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// endSession sends a request to /oauth/end_session as the holder of cookie
// (none when empty) and returns the status, body and the response.
func (h *harness) endSession(t *testing.T, method string, params url.Values, cookie string) (int, string, *http.Response) {
	t.Helper()
	target := h.srv.URL + "/api/auth/oauth/end_session"
	var req *http.Request
	if method == http.MethodGet {
		req, _ = http.NewRequest(method, target+"?"+params.Encode(), nil)
	} else {
		req, _ = http.NewRequest(method, target, strings.NewReader(params.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	}
	res, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatalf("end_session: %v", err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res
}

var confirmField = regexp.MustCompile(`name="confirm" value="([0-9a-f]+)"`)

func TestEndSession_WithoutHintAsksBeforeSigningOut(t *testing.T) {
	h := newHarness(t)
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, res := h.endSession(t, http.MethodGet, url.Values{}, userCookie)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 confirmation page", status)
	}
	if !h.userHasSession(t, userID) {
		t.Fatal("session ended without the user confirming")
	}
	if !confirmField.MatchString(body) || !strings.Contains(body, "<form") {
		t.Fatalf("no confirmation form in page: %s", body)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "form-action 'self'") {
		t.Fatalf("confirmation page CSP = %q, want framing refused and the form allowed to post back", csp)
	}
}

func TestEndSession_ConfirmedPostSignsOut(t *testing.T) {
	h := newHarness(t)
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")

	_, page, _ := h.endSession(t, http.MethodGet, url.Values{}, userCookie)
	m := confirmField.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no confirmation value in page: %s", page)
	}

	status, _, _ := h.endSession(t, http.MethodPost, url.Values{"confirm": {m[1]}}, userCookie)
	if status != http.StatusOK {
		t.Fatalf("confirmed sign-out: status %d", status)
	}
	if h.userHasSession(t, userID) {
		t.Fatal("session survived a confirmed sign-out")
	}
}

func TestEndSession_ForgedConfirmationDoesNotSignOut(t *testing.T) {
	h := newHarness(t)
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")
	_, otherCookie := h.seedUser(t, "bob@idp.test", "user")

	// A confirmation value lifted from someone else's page must not work.
	_, page, _ := h.endSession(t, http.MethodGet, url.Values{}, otherCookie)
	m := confirmField.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no confirmation value in page: %s", page)
	}

	for _, forged := range []string{m[1], "deadbeef", ""} {
		h.endSession(t, http.MethodPost, url.Values{"confirm": {forged}}, userCookie)
		if !h.userHasSession(t, userID) {
			t.Fatalf("confirm=%q signed the user out", forged)
		}
	}
}

func TestEndSession_InvalidHintAsksBeforeSigningOut(t *testing.T) {
	h := newHarness(t)
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, _ := h.endSession(t, http.MethodGet, url.Values{"id_token_hint": {"not.a.valid.jwt"}}, userCookie)
	if status != http.StatusOK || !confirmField.MatchString(body) {
		t.Fatalf("invalid hint: got %d, want the confirmation page", status)
	}
	if !h.userHasSession(t, userID) {
		t.Fatal("an invalid id_token_hint signed the user out")
	}
}

func TestEndSession_HintForAnotherUserIsRefused(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, aliceCookie := h.seedUser(t, "alice@idp.test", "user")
	bobID, bobCookie := h.seedUser(t, "bob@idp.test", "user")

	postLogout := "https://app.example/after-logout"
	_, aliceIDToken := h.idTokenFor(t, adminCookie, aliceCookie, "https://app.example/callback", postLogout)

	params := url.Values{"id_token_hint": {aliceIDToken}, "post_logout_redirect_uri": {postLogout}}
	status, _, res := h.endSession(t, http.MethodGet, params, bobCookie)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d (Location %q), want 400", status, res.Header.Get("Location"))
	}
	if !h.userHasSession(t, bobID) {
		t.Fatal("another user's id_token_hint signed the session's user out")
	}
}

func TestEndSession_ConfirmationKeepsTheRedirectRequest(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")
	postLogout := "https://app.example/after-logout"
	cid, _ := h.idTokenFor(t, adminCookie, userCookie, "https://app.example/callback", postLogout)

	params := url.Values{"client_id": {cid}, "post_logout_redirect_uri": {postLogout}, "state": {`"><script>`}}
	_, page, _ := h.endSession(t, http.MethodGet, params, userCookie)
	if strings.Contains(page, `"><script>`) {
		t.Fatalf("confirmation page echoes a parameter unescaped: %s", page)
	}
	m := confirmField.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no confirmation value in page: %s", page)
	}

	params.Set("confirm", m[1])
	status, _, res := h.endSession(t, http.MethodPost, params, userCookie)
	if status != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), postLogout) {
		t.Fatalf("confirmed sign-out: got %d to %q, want 302 to %s", status, res.Header.Get("Location"), postLogout)
	}
	if h.userHasSession(t, userID) {
		t.Fatal("session survived a confirmed sign-out")
	}
}

func TestEndSession_WithoutSessionNeedsNoConfirmation(t *testing.T) {
	h := newHarness(t)
	status, body, _ := h.endSession(t, http.MethodGet, url.Values{}, "")
	if status != http.StatusOK || confirmField.MatchString(body) {
		t.Fatalf("no session: got %d %s, want the logged-out page", status, body)
	}
}

func TestEndSession_RequestWithoutTheCookieLeavesTheCookieAlone(t *testing.T) {
	h := newHarness(t)
	userID, _ := h.seedUser(t, "alice@idp.test", "user")

	// What a cross-site auto-submitted form delivers under SameSite=Lax (POST)
	// or Strict (GET): the request, without the session cookie.
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		target := h.srv.URL + "/api/auth/oauth/end_session"
		req, _ := http.NewRequest(method, target, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://evil.example")
		res, err := noRedirectClient().Do(req)
		if err != nil {
			t.Fatalf("%s end_session: %v", method, err)
		}
		res.Body.Close()
		if sc := res.Header.Values("Set-Cookie"); len(sc) != 0 {
			t.Fatalf("%s without the session cookie answered Set-Cookie %q; the browser would drop its session unconfirmed", method, sc)
		}
	}
	if !h.userHasSession(t, userID) {
		t.Fatal("session ended by a request that never carried it")
	}
}

func TestEndSession_AccessTokenIsNotAnIDTokenHint(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	userID, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)
	_, minted := h.codeFlow(t, userCookie, cid, secret, redirect)

	status, body, _ := h.endSession(t, http.MethodGet, url.Values{"id_token_hint": {minted.access}}, userCookie)
	if status != http.StatusOK || !confirmField.MatchString(body) {
		t.Fatalf("access token as id_token_hint: got %d, want the confirmation page", status)
	}
	if !h.userHasSession(t, userID) {
		t.Fatal("an access token passed as id_token_hint signed the user out without confirming")
	}
}
