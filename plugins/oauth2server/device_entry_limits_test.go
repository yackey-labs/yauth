package oauth2server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/plugins/oauth2server"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// newHarnessWithRateLimits is newHarness with the deployment's rate-limit
// rules replaced.
func newHarnessWithRateLimits(t *testing.T, limits yauth.RateLimitConfig) *harness {
	t.Helper()
	r := memrepo.New()
	cfg := yauth.NewDefaultConfig()
	cfg.RateLimit = limits
	ya, err := yauth.New(r, cfg).
		WithJWTSecret([]byte("test-only-jwt-secret-please-change-32b")).
		WithPlugin(oauth2server.New(oauth2server.Config{Issuer: "http://idp.test", BasePath: "/api/auth"})).
		Build()
	if err != nil {
		t.Fatalf("build yauth: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &harness{srv: srv, repo: r}
}

func (h *harness) enterUserCode(t *testing.T, cookie, userCode string) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"user_code": userCode})
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/api/auth/oauth/device", strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("device entry: %v", err)
	}
	defer res.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body
}

func TestDeviceEntry_LimitedPerIP(t *testing.T) {
	h := newHarnessWithRateLimits(t, yauth.RateLimitConfig{
		OAuthDeviceVerify: yauth.RateLimitRule{Max: yauth.RateLimitMax(3), Window: time.Minute},
	})
	// One guess per user, so only the per-IP budget can trip.
	for i := 0; i < 3; i++ {
		_, cookie := h.seedUser(t, fmt.Sprintf("u%d@idp.test", i), "user")
		if status, body := h.enterUserCode(t, cookie, "BCDF-GHJK"); status == http.StatusTooManyRequests {
			t.Fatalf("guess %d refused inside the budget: %v", i, body)
		}
	}
	_, cookie := h.seedUser(t, "late@idp.test", "user")
	if status, _ := h.enterUserCode(t, cookie, "BCDF-GHJK"); status != http.StatusTooManyRequests {
		t.Fatalf("guess past the per-IP budget: status %d, want 429", status)
	}
}

func TestDeviceEntry_LimitedPerUserWhateverTheIP(t *testing.T) {
	h := newHarnessWithRateLimits(t, yauth.RateLimitConfig{
		OAuthDeviceVerify: yauth.RateLimitRule{Max: yauth.RateLimitMax(0)},
	})
	_, guesser := h.seedUser(t, "guesser@idp.test", "user")
	_, bystander := h.seedUser(t, "bystander@idp.test", "user")

	var status int
	for i := 0; i < 50 && status != http.StatusTooManyRequests; i++ {
		status, _ = h.enterUserCode(t, guesser, "BCDF-GHJK")
	}
	if status != http.StatusTooManyRequests {
		t.Fatal("one user kept guessing user codes with the per-IP limiter off and was never refused")
	}
	if status, body := h.enterUserCode(t, bystander, "BCDF-GHJK"); status == http.StatusTooManyRequests {
		t.Fatalf("another user was refused by the guesser's budget: %v", body)
	}
}

func TestDevicePolling_FasterThanIntervalGetsSlowDown(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, _, _ := h.createClient(t, adminCookie, `{"name":"tv","redirect_uris":[],"grant_types":["urn:ietf:params:oauth:grant-type:device_code"],"scopes":["read"],"is_public":true,"token_endpoint_auth_method":"none"}`)

	status, da := h.postForm(t, "/api/auth/oauth/device/code", url.Values{"client_id": {clientID}, "scope": {"read"}}, "", "")
	if status != http.StatusOK {
		t.Fatalf("device/code: %d %v", status, da)
	}
	deviceCode := da["device_code"].(string)
	interval := int(da["interval"].(float64))
	poll := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
		"client_id":   {clientID},
	}

	if _, body := h.postForm(t, "/api/auth/oauth/token", poll, "", ""); body["error"] != "authorization_pending" {
		t.Fatalf("first poll: %v, want authorization_pending", body)
	}
	if _, body := h.postForm(t, "/api/auth/oauth/token", poll, "", ""); body["error"] != "slow_down" {
		t.Fatalf("immediate second poll: %v, want slow_down", body)
	}

	ctx := context.Background()
	dc, err := h.repo.GetDeviceCodeByDeviceCodeHash(ctx, auth.HashToken(deviceCode))
	if err != nil {
		t.Fatal(err)
	}
	if dc.Interval != interval+5 {
		t.Fatalf("interval after slow_down = %d, want %d (RFC 8628 §3.5)", dc.Interval, interval+5)
	}

	// A poll that respects the (raised) interval is answered normally.
	if err := h.repo.UpdateDeviceCodeLastPolled(ctx, dc.ID, time.Now().UTC().Add(-time.Duration(dc.Interval+1)*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, body := h.postForm(t, "/api/auth/oauth/token", poll, "", ""); body["error"] != "authorization_pending" {
		t.Fatalf("poll after the interval: %v, want authorization_pending", body)
	}
}
