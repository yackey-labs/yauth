package ssooidc_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugins/apikey"
	"github.com/yackey-labs/yauth/plugins/asymjwt"
	"github.com/yackey-labs/yauth/plugins/ssooidc"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// handshakeRig is an RP that can run the whole guided federation handshake
// against a fake IdP, with an install admin reachable both by session cookie
// and by API key.
type handshakeRig struct {
	rp        *httptest.Server
	repo      *memrepo.Repo
	idp       *httptest.Server
	redeems   *atomic.Int32
	adminSess string
	adminKey  string
}

func newHandshakeRig(t *testing.T, tweak func(*yauth.YAuthConfig)) *handshakeRig {
	t.Helper()
	redeems := &atomic.Int32{}
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/federate/redeem" {
			redeems.Add(1)
			var body struct{ Grant string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Grant == spentGrant {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "grant already used"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "idp-cid", "client_secret": "idp-secret"})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(idp.Close)

	r := memrepo.New()
	cfg := yauth.NewDefaultConfig()
	cfg.BaseURL = "https://rp.test.example"
	cfg.AllowAdminMachineCallers = true
	if tweak != nil {
		tweak(&cfg)
	}
	now := time.Now().UTC()
	adminID := uuid.NewString()
	if _, err := r.CreateUser(t.Context(), domain.NewUser{ID: adminID, Email: "admin@rp.test", Role: "admin", EmailVerified: true, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	sess, _, err := auth.IssueSession(t.Context(), r, adminID, nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	role := "admin"
	gen, err := apikey.GenerateKey("yak")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CreateAPIKey(t.Context(), domain.NewAPIKey{ID: uuid.NewString(), UserID: &adminID, KeyPrefix: gen.Prefix, KeyHash: gen.Hash, Name: "admin", Role: &role, CreatedByUserID: adminID, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	asym, err := asymjwt.New(asymjwt.Config{KeyType: "RS256", KID: "t1", PrivateKeyPEM: privPEM, PublicKeyPEM: pubPEM})
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], "0123456789abcdef0123456789abcdef")
	ssoP, err := ssooidc.New(ssooidc.Config{EncryptionKey: key, SelfIssuer: "https://rp.test.example/api/auth", AllowPrivateNetworkIDP: true})
	if err != nil {
		t.Fatal(err)
	}
	ya, err := yauth.New(r, cfg).WithPlugin(apikey.New(apikey.Config{})).WithPlugin(asym).WithPlugin(ssoP).Build()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	rp := httptest.NewServer(mux)
	t.Cleanup(rp.Close)
	return &handshakeRig{rp: rp, repo: r, idp: idp, redeems: redeems, adminSess: sess, adminKey: gen.Plaintext}
}

func (h *handshakeRig) startURL() string {
	return h.rp.URL + "/api/auth/sso/federate/start?" + url.Values{"idp": {h.idp.URL}, "name": {"central"}}.Encode()
}

// spentGrant is a grant the fake IdP refuses to redeem.
const spentGrant = "spent-grant"

func (h *handshakeRig) returnURL(signedReq string) string {
	return h.returnURLWithGrant(signedReq, "one-time-grant")
}

func (h *handshakeRig) returnURLWithGrant(signedReq, grant string) string {
	return h.rp.URL + "/api/auth/sso/federate/return?" + url.Values{"req": {signedReq}, "grant": {grant}}.Encode()
}

// adminBrowser is a cookie jar already holding the admin's session, so cookies
// the RP sets (the binding cookie) come back on later requests the way a real
// browser would send them.
func (h *handshakeRig) adminBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(h.rp.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "yauth_session", Value: h.adminSess, Path: "/"}})
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func navigate(t *testing.T, c *http.Client, rawURL string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil) //nolint:noctx
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() }) //nolint:errcheck
	return res
}

func sessionOnly(sess string) map[string]string {
	return map[string]string{"Cookie": "yauth_session=" + sess}
}

var (
	sameOriginNav = map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate"}
	crossSiteNav  = map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"}
)

func withHeaders(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func signedRequestFrom(t *testing.T, res *http.Response) string {
	t.Helper()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("start: expected 302, got %d", res.StatusCode)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	req := loc.Query().Get("req")
	if req == "" {
		t.Fatalf("no signed request in %q", res.Header.Get("Location"))
	}
	return req
}

func bindingCookie(res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Name, "yauth_lb_") {
			return c
		}
	}
	return nil
}

func (h *handshakeRig) assertNothingSeeded(t *testing.T) {
	t.Helper()
	conns, err := h.repo.ListAllSsoConnections(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 0 {
		t.Fatalf("expected no SSO connection, found %d", len(conns))
	}
	if n := h.redeems.Load(); n != 0 {
		t.Fatalf("grant was redeemed %d time(s) on a refused handshake", n)
	}
}

// The audit's attack: a page on another site sends the admin's browser to
// /sso/federate/start with parameters of its choosing (a global connection to
// the attacker's IdP, JIT on, admin role), then bounces it straight back to
// /sso/federate/return. Only the admin's ambient SameSite=Lax session cookie
// rides along.
func TestFederateHandshake_CrossSiteNavigationSeedsNoConnection(t *testing.T) {
	h := newHandshakeRig(t, nil)

	q := url.Values{"idp": {h.idp.URL}, "default_role": {"admin"}, "jit": {"true"}, "launch_redirect": {"https://attacker.example/pwned"}}
	res := navigate(t, &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		h.rp.URL+"/api/auth/sso/federate/start?"+q.Encode(),
		withHeaders(sessionOnly(h.adminSess), crossSiteNav, map[string]string{"Referer": "https://attacker.example/lure"}))

	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site start: expected 403, got %d Location=%q", res.StatusCode, res.Header.Get("Location"))
	}
	if loc := res.Header.Get("Location"); loc != "" {
		t.Fatalf("cross-site start must not redirect anywhere, got %q", loc)
	}
	if c := bindingCookie(res); c != nil {
		t.Fatalf("cross-site start must not set a binding cookie, got %s", c.Name)
	}
	h.assertNothingSeeded(t)
}

// The same attack without a cross-site page: a navigation no page of this
// deployment vouches for. Each case runs both legs in one cookie jar, the
// admin's own browser, so the binding cookie cannot be what stops it.
func TestFederateHandshake_NavigationNotVouchedForByThisDeploymentSeedsNoConnection(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
	}{
		{"link opened from a mail or chat app", map[string]string{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate"}},
		{"plain link on a sibling subdomain", map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Referer": "https://blog.rp.test.example/post"}},
		{"browser without Fetch Metadata following a foreign link", map[string]string{"Referer": "https://attacker.example/lure"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHandshakeRig(t, nil)
			browser := h.adminBrowser(t)
			q := url.Values{"idp": {h.idp.URL}, "default_role": {"admin"}, "jit": {"true"}}
			res := navigate(t, browser, h.rp.URL+"/api/auth/sso/federate/start?"+q.Encode(), tc.headers)
			if res.StatusCode != http.StatusForbidden {
				t.Fatalf("start: expected 403, got %d Location=%q", res.StatusCode, res.Header.Get("Location"))
			}
			if c := bindingCookie(res); c != nil {
				t.Fatalf("refused start must not set a binding cookie, got %s", c.Name)
			}
			h.assertNothingSeeded(t)
		})
	}
}

func TestFederateHandshake_BrowserStartAndReturnSeedsConnectionAndClearsBinding(t *testing.T) {
	h := newHandshakeRig(t, nil)
	browser := h.adminBrowser(t)

	res := navigate(t, browser, h.startURL(), sameOriginNav)
	signedReq := signedRequestFrom(t, res)
	if !strings.HasPrefix(res.Header.Get("Location"), h.idp.URL+"/federate/approve?req=") {
		t.Fatalf("start should send the admin to the IdP approval page, got %q", res.Header.Get("Location"))
	}
	set := bindingCookie(res)
	if set == nil {
		t.Fatal("browser start must set a binding cookie")
	}
	if !set.HttpOnly || set.SameSite != http.SameSiteLaxMode || set.MaxAge <= 0 || set.MaxAge > 600 {
		t.Fatalf("binding cookie should be HttpOnly, SameSite=Lax, short-lived; got HttpOnly=%v SameSite=%v MaxAge=%d", set.HttpOnly, set.SameSite, set.MaxAge)
	}
	if strings.Contains(signedReq, set.Value) || strings.Contains(decodeJWTPayload(t, signedReq), set.Value) {
		t.Fatal("the signed request must carry a digest of the binding secret, never the secret itself")
	}

	// The IdP's approval page sends the browser back: cross-site, top-level GET.
	res = navigate(t, browser, h.returnURL(signedReq), crossSiteNav)
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/admin/sso" {
		t.Fatalf("return: expected 302 to /admin/sso, got %d Location=%q", res.StatusCode, res.Header.Get("Location"))
	}
	cleared := bindingCookie(res)
	if cleared == nil || cleared.Name != set.Name || cleared.MaxAge >= 0 {
		t.Fatalf("return must clear the binding cookie %s, got %+v", set.Name, cleared)
	}
	conns, err := h.repo.ListAllSsoConnections(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 1 || conns[0].Name != "central" {
		t.Fatalf("expected the one connection named central, got %+v", conns)
	}
	if h.redeems.Load() != 1 {
		t.Fatalf("expected exactly one grant redemption, got %d", h.redeems.Load())
	}
}

func TestFederateReturn_WithoutBindingCookieSeedsNoConnection(t *testing.T) {
	h := newHandshakeRig(t, nil)
	signedReq := signedRequestFrom(t, navigate(t, h.adminBrowser(t), h.startURL(), sameOriginNav))

	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res := navigate(t, plain, h.returnURL(signedReq), withHeaders(sessionOnly(h.adminSess), crossSiteNav))
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("return without binding cookie: expected 403, got %d", res.StatusCode)
	}
	h.assertNothingSeeded(t)
}

func TestFederateReturn_WithMismatchedBindingCookieSeedsNoConnection(t *testing.T) {
	h := newHandshakeRig(t, nil)
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	first := navigate(t, plain, h.startURL(), withHeaders(sessionOnly(h.adminSess), sameOriginNav))
	firstReq, firstCookie := signedRequestFrom(t, first), bindingCookie(first)
	second := navigate(t, plain, h.startURL(), withHeaders(sessionOnly(h.adminSess), sameOriginNav))
	secondCookie := bindingCookie(second)
	if firstCookie == nil || secondCookie == nil || firstCookie.Value == secondCookie.Value {
		t.Fatal("each start must mint its own binding secret")
	}

	// The first request's cookie name, carrying another handshake's secret.
	forged := "yauth_session=" + h.adminSess + "; " + firstCookie.Name + "=" + secondCookie.Value
	res := navigate(t, plain, h.returnURL(firstReq), withHeaders(map[string]string{"Cookie": forged}, crossSiteNav))
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("return with a mismatched binding cookie: expected 403, got %d", res.StatusCode)
	}
	h.assertNothingSeeded(t)
}

func TestFederateReturn_FailedReturnClearsBindingCookie(t *testing.T) {
	h := newHandshakeRig(t, nil)
	browser := h.adminBrowser(t)
	start := navigate(t, browser, h.startURL(), sameOriginNav)
	signedReq, set := signedRequestFrom(t, start), bindingCookie(start)

	res := navigate(t, browser, h.returnURLWithGrant(signedReq, spentGrant), crossSiteNav)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("return with an unredeemable grant: expected 502, got %d", res.StatusCode)
	}
	cleared := bindingCookie(res)
	if cleared == nil || cleared.Name != set.Name || cleared.MaxAge >= 0 {
		t.Fatalf("a failed return must still clear the binding cookie %s, got %+v", set.Name, cleared)
	}
	conns, err := h.repo.ListAllSsoConnections(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 0 {
		t.Fatalf("a failed return must seed nothing, found %d", len(conns))
	}
}

func TestFederateStart_SecureDeploymentKeepsBindingCookieLax(t *testing.T) {
	h := newHandshakeRig(t, func(c *yauth.YAuthConfig) { c.CookieSecure = true })
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res := navigate(t, plain, h.startURL(), withHeaders(sessionOnly(h.adminSess), sameOriginNav))
	set := bindingCookie(res)
	if set == nil {
		t.Fatalf("browser start must set a binding cookie, got status %d", res.StatusCode)
	}
	if !set.Secure || set.SameSite != http.SameSiteLaxMode {
		t.Fatalf("on a Secure deployment the binding cookie should be Secure and SameSite=Lax, got Secure=%v SameSite=%v", set.Secure, set.SameSite)
	}
}

// A handshake started by an API key carries no browser binding. It must not
// be finishable through an admin's browser, or a leaked request could be
// replayed against a logged-in admin; an API key can still finish it.
func TestFederateReturn_MachineStartedRequestFinishesOnlyForMachineCaller(t *testing.T) {
	h := newHandshakeRig(t, nil)
	signedReq := signedRequestFrom(t, getWithKey(t, h.startURL(), h.adminKey))

	res := navigate(t, h.adminBrowser(t), h.returnURL(signedReq), crossSiteNav)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("browser finishing a machine-started handshake: expected 403, got %d", res.StatusCode)
	}
	h.assertNothingSeeded(t)

	res = getWithKey(t, h.returnURL(signedReq), h.adminKey)
	res.Body.Close() //nolint:errcheck
	if res.StatusCode != http.StatusFound {
		t.Fatalf("machine return: expected 302, got %d", res.StatusCode)
	}
	conns, err := h.repo.ListAllSsoConnections(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 1 {
		t.Fatalf("machine start + machine return should seed one connection, got %d", len(conns))
	}
}

func TestFederateStart_CrossSiteNavigationHonoursOperatorAllowances(t *testing.T) {
	t.Run("console origin on the cross-site allow-list", func(t *testing.T) {
		h := newHandshakeRig(t, func(c *yauth.YAuthConfig) { c.CrossSiteWrites.Origins = []string{"https://console.example"} })
		res := navigate(t, h.adminBrowser(t), h.startURL(), withHeaders(crossSiteNav, map[string]string{"Referer": "https://console.example/admin/sso"}))
		if res.StatusCode != http.StatusFound || bindingCookie(res) == nil {
			t.Fatalf("allow-listed console: expected 302 with a binding cookie, got %d", res.StatusCode)
		}
		res = navigate(t, h.adminBrowser(t), h.startURL(), withHeaders(crossSiteNav, map[string]string{"Referer": "https://other.example/"}))
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("unlisted origin: expected 403, got %d", res.StatusCode)
		}
	})
	t.Run("console on an allow-listed sibling subdomain", func(t *testing.T) {
		h := newHandshakeRig(t, func(c *yauth.YAuthConfig) { c.CrossSiteWrites.Origins = []string{"https://console.rp.test.example"} })
		sameSiteNav := map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Referer": "https://console.rp.test.example/admin/sso"}
		res := navigate(t, h.adminBrowser(t), h.startURL(), sameSiteNav)
		if res.StatusCode != http.StatusFound || bindingCookie(res) == nil {
			t.Fatalf("allow-listed sibling console: expected 302 with a binding cookie, got %d", res.StatusCode)
		}
	})
	t.Run("cross-site writes switched off", func(t *testing.T) {
		h := newHandshakeRig(t, func(c *yauth.YAuthConfig) { c.CrossSiteWrites.Allow = true })
		res := navigate(t, h.adminBrowser(t), h.startURL(), crossSiteNav)
		if res.StatusCode != http.StatusFound {
			t.Fatalf("kill switch: expected 302, got %d", res.StatusCode)
		}
	})
}

func decodeJWTPayload(t *testing.T, jwt string) string {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", jwt)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}
