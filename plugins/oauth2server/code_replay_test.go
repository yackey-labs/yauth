package oauth2server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
)

type issuedTokens struct {
	access, refresh string
}

// codeFlow runs authorize+consent+exchange for a fresh code and
// returns the exchange form (so it can be replayed) and the tokens it minted.
func (h *harness) codeFlow(t *testing.T, userCookie, cid, secret, redirect string) (url.Values, issuedTokens) {
	t.Helper()
	code := h.authorizeWithStoredConsent(t, userCookie, cid, redirect)
	form := exchangeForm(code, redirect, cid, secret, claimsTestVerifier)
	status, tok := h.postForm(t, "/api/auth/oauth/token", form, "", "")
	if status != http.StatusOK {
		t.Fatalf("first exchange: %d %v", status, tok)
	}
	return form, issuedTokens{access: tok["access_token"].(string), refresh: tok["refresh_token"].(string)}
}

// authorizeWithStoredConsent returns a fresh code for a user who may already
// have consented to scope openid: the first time through it answers the
// consent prompt, later times /authorize redirects with a code straight away.
func (h *harness) authorizeWithStoredConsent(t *testing.T, userCookie, cid, redirect string) string {
	t.Helper()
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
		t.Fatalf("authorize: %v", err)
	}
	defer res.Body.Close()
	var out struct {
		RedirectURL string `json:"redirect_url"`
		RequestID   string `json:"request_id"`
		CSRFToken   string `json:"csrf_token"`
	}
	_ = json.NewDecoder(res.Body).Decode(&out)
	if out.RedirectURL == "" {
		_, out.RedirectURL = h.answerConsent(t, userCookie, out.RequestID, out.CSRFToken, true)
	}
	code := queryParam(out.RedirectURL, "code")
	if code == "" {
		t.Fatalf("no code in %q", out.RedirectURL)
	}
	return code
}

func (h *harness) refreshStatus(t *testing.T, cid, secret, refresh string) (int, map[string]any) {
	t.Helper()
	f := url.Values{}
	f.Set("grant_type", "refresh_token")
	f.Set("refresh_token", refresh)
	f.Set("client_id", cid)
	f.Set("client_secret", secret)
	return h.postForm(t, "/api/auth/oauth/token", f, "", "")
}

func (h *harness) introspectActive(t *testing.T, cid, secret, token string) bool {
	t.Helper()
	f := url.Values{}
	f.Set("token", token)
	f.Set("client_id", cid)
	f.Set("client_secret", secret)
	status, body := h.postForm(t, "/api/auth/oauth/introspect", f, "", "")
	if status != http.StatusOK {
		t.Fatalf("introspect: %d %v", status, body)
	}
	active, _ := body["active"].(bool)
	return active
}

func TestCodeReplay_RevokesWhatTheCodeMinted(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	form, minted := h.codeFlow(t, userCookie, cid, secret, redirect)
	if !h.introspectActive(t, cid, secret, minted.access) {
		t.Fatal("access token inactive before any replay")
	}

	status, body := h.postForm(t, "/api/auth/oauth/token", form, "", "")
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("replay: got %d %v, want 400 invalid_grant", status, body)
	}

	if status, body := h.refreshStatus(t, cid, secret, minted.refresh); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("refresh from a replayed code: got %d %v, want 400 invalid_grant", status, body)
	}
	if h.introspectActive(t, cid, secret, minted.access) {
		t.Fatal("access token from a replayed code still introspects active")
	}
}

func TestCodeReplay_LeavesOtherCodesTokensAlone(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	replayed, _ := h.codeFlow(t, userCookie, cid, secret, redirect)
	_, untouched := h.codeFlow(t, userCookie, cid, secret, redirect)

	if status, _ := h.postForm(t, "/api/auth/oauth/token", replayed, "", ""); status == http.StatusOK {
		t.Fatal("replay succeeded")
	}

	if !h.introspectActive(t, cid, secret, untouched.access) {
		t.Fatal("another code's access token was revoked by an unrelated replay")
	}
	if status, body := h.refreshStatus(t, cid, secret, untouched.refresh); status != http.StatusOK {
		t.Fatalf("another code's refresh token was revoked by an unrelated replay: %d %v", status, body)
	}
}

func TestCodeReplay_RevokesRotatedRefreshTokensToo(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	form, minted := h.codeFlow(t, userCookie, cid, secret, redirect)
	status, rotated := h.refreshStatus(t, cid, secret, minted.refresh)
	if status != http.StatusOK {
		t.Fatalf("rotation: %d %v", status, rotated)
	}

	if status, _ := h.postForm(t, "/api/auth/oauth/token", form, "", ""); status == http.StatusOK {
		t.Fatal("replay succeeded")
	}
	if status, body := h.refreshStatus(t, cid, secret, rotated["refresh_token"].(string)); status != http.StatusBadRequest {
		t.Fatalf("rotated refresh token survived the replay: %d %v", status, body)
	}
}

// replayBeforeRefreshInsert runs onFirstInsert just before the first refresh
// token is stored: the moment a replay racing the first exchange can land.
type replayBeforeRefreshInsert struct {
	repo.Repository
	once          *sync.Once
	onFirstInsert func()
}

func (r replayBeforeRefreshInsert) CreateRefreshToken(ctx context.Context, in domain.NewRefreshToken) error {
	r.once.Do(r.onFirstInsert)
	return r.Repository.CreateRefreshToken(ctx, in)
}

func TestCodeReplay_RacingTheFirstExchangeStillRevokes(t *testing.T) {
	var replay func()
	h := newHarnessWrapped(t, func(r repo.Repository) repo.Repository {
		return replayBeforeRefreshInsert{Repository: r, once: &sync.Once{}, onFirstInsert: func() { replay() }}
	})
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	code := h.authorizeWithStoredConsent(t, userCookie, cid, redirect)
	form := exchangeForm(code, redirect, cid, secret, claimsTestVerifier)
	replayStatus := 0
	replay = func() { replayStatus, _ = h.postForm(t, "/api/auth/oauth/token", form, "", "") }

	status, tok := h.postForm(t, "/api/auth/oauth/token", form, "", "")
	if replayStatus != http.StatusBadRequest {
		t.Fatalf("racing replay: status %d, want 400", replayStatus)
	}
	if status == http.StatusOK {
		t.Fatalf("the exchange a replay raced still handed out tokens: %v", tok)
	}
	if rt, _ := tok["refresh_token"].(string); rt != "" {
		if st, _ := h.refreshStatus(t, cid, secret, rt); st == http.StatusOK {
			t.Fatal("refresh token from a raced exchange still rotates")
		}
	}
}

func TestCodeReplay_ByAnotherClientRevokesNothing(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)
	otherCID, otherSecret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	form, minted := h.codeFlow(t, userCookie, cid, secret, redirect)
	form.Set("client_id", otherCID)
	form.Set("client_secret", otherSecret)
	if status, _ := h.postForm(t, "/api/auth/oauth/token", form, "", ""); status == http.StatusOK {
		t.Fatal("another client redeemed the spent code")
	}

	if !h.introspectActive(t, cid, secret, minted.access) {
		t.Fatal("another client revoked the code owner's access token by presenting the spent code")
	}
	if status, body := h.refreshStatus(t, cid, secret, minted.refresh); status != http.StatusOK {
		t.Fatalf("another client revoked the code owner's refresh token by presenting the spent code: %d %v", status, body)
	}
}
