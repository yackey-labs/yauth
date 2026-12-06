package oauth2server_test

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	yauth "github.com/yackey-labs/yauth"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/plugins/asymjwt"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/oauth2server"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
	"github.com/yackey-labs/yauth/yautherr"
)

const (
	appClientID = "https://app.example.com/oauth/client.json"
	appRedirect = "https://app.example.com/callback"
)

// documentHost stands in for the internet: it answers the plugin's document
// fetches from in-process handlers and records every request it is sent.
type documentHost struct {
	mu       sync.Mutex
	handlers map[string]http.Handler
	requests []*http.Request
}

func (d *documentHost) RoundTrip(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	d.requests = append(d.requests, req.Clone(context.Background()))
	h := d.handlers[req.URL.String()]
	d.mu.Unlock()
	if h == nil {
		return nil, errors.New("no route to host")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return rec.Result(), nil
}

func (d *documentHost) serve(rawURL string, h http.HandlerFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handlers[rawURL] = h
}

// serveDocument publishes doc as JSON at rawURL with the given Cache-Control.
func (d *documentHost) serveDocument(rawURL string, doc map[string]any, cacheControl string) {
	body, _ := json.Marshal(doc)
	d.serve(rawURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		_, _ = w.Write(body)
	})
}

// fetches counts the requests sent to rawURL, or to any URL when rawURL is "".
func (d *documentHost) fetches(rawURL string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, r := range d.requests {
		if rawURL == "" || r.URL.String() == rawURL {
			n++
		}
	}
	return n
}

func (d *documentHost) lastRequest() *http.Request {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.requests) == 0 {
		return nil
	}
	return d.requests[len(d.requests)-1]
}

// appDocument is a valid document for the public client at appClientID.
func appDocument() map[string]any {
	return map[string]any{
		"client_id":     appClientID,
		"client_name":   "Example App",
		"redirect_uris": []string{appRedirect},
		"grant_types":   []string{"authorization_code", "refresh_token"},
	}
}

type cimdHarness struct {
	*harness
	docs *documentHost
}

// newCIMDHarness builds a server whose document fetches go to docs. tweak may
// adjust the plugin config.
func newCIMDHarness(t *testing.T, tweak func(*oauth2server.Config), extra ...plugin.Plugin) *cimdHarness {
	t.Helper()
	return newCIMDHarnessWrapped(t, tweak, nil, extra...)
}

// newCIMDHarnessWrapped is newCIMDHarness with the repo yauth sees optionally
// wrapped; h.repo stays the underlying memrepo.
func newCIMDHarnessWrapped(t *testing.T, tweak func(*oauth2server.Config), wrap func(repo.Repository) repo.Repository, extra ...plugin.Plugin) *cimdHarness {
	t.Helper()
	docs := &documentHost{handlers: map[string]http.Handler{}}
	cfg := oauth2server.Config{
		Issuer:         "http://idp.test",
		BasePath:       "/api/auth",
		AccessTTL:      5 * time.Minute,
		AuthCodeTTL:    time.Minute,
		CIMDHTTPClient: &http.Client{Transport: docs},
	}
	if tweak != nil {
		tweak(&cfg)
	}
	r := memrepo.New()
	var yr repo.Repository = r
	if wrap != nil {
		yr = wrap(r)
	}
	b := yauth.New(yr, yauth.NewDefaultConfig()).
		WithJWTSecret([]byte("test-only-jwt-secret-please-change-32b"))
	for _, pl := range extra {
		b = b.WithPlugin(pl)
	}
	ya, err := b.WithPlugin(bearer.New(bearer.Config{})).
		WithPlugin(oauth2server.New(cfg)).
		Build()
	if err != nil {
		t.Fatalf("build yauth: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &cimdHarness{harness: &harness{srv: srv, repo: r}, docs: docs}
}

// noRedirects is an HTTP client that reports a redirect instead of following it.
var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// authorize sends a signed-in user to /authorize and returns the status, the
// JSON body and any Location header.
func (h *cimdHarness) authorize(t *testing.T, cookie, clientID, redirect string) (int, map[string]any, string) {
	t.Helper()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"scope":                 {"openid"},
		"state":                 {"st"},
		"code_challenge":        {pkceS256(claimsTestVerifier)},
		"code_challenge_method": {"S256"},
	}
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/api/auth/oauth/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	res, err := noRedirects.Do(req)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	defer res.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body, res.Header.Get("Location")
}

// requireRefusedWithoutRedirect checks /authorize refused the client with
// wantError and sent the browser nowhere.
func requireRefusedWithoutRedirect(t *testing.T, status int, body map[string]any, location string, wantStatus int, wantError string) {
	t.Helper()
	if status != wantStatus || body["error"] != wantError {
		t.Fatalf("got %d %v, want %d %s", status, body, wantStatus, wantError)
	}
	if location != "" || body["redirect_url"] != nil {
		t.Fatalf("refusal sent the browser on: location %q body %v", location, body)
	}
}

// expireDocument moves a stored document client's cache expiry to ago in the
// past, as if its cache lifetime had run out.
func (h *cimdHarness) expireDocument(t *testing.T, clientID string, ago time.Duration) {
	t.Helper()
	ctx := context.Background()
	c, err := h.repo.GetOAuth2ClientByClientID(ctx, clientID)
	if err != nil {
		t.Fatalf("read client: %v", err)
	}
	_, err = h.repo.UpsertMetadataDocumentClient(ctx, domain.MetadataDocumentClient{
		ID:                      c.ID,
		CreatedAt:               c.CreatedAt,
		ClientID:                c.ClientID,
		ClientName:              c.ClientName,
		RedirectURIs:            c.RedirectURIs,
		GrantTypes:              c.GrantTypes,
		Scopes:                  c.Scopes,
		IsPublic:                c.IsPublic,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		JWKSURI:                 c.JWKSURI,
		JWKS:                    c.JWKS,
		ClientURI:               c.ClientURI,
		FetchedAt:               time.Now().UTC().Add(-ago - time.Hour),
		ExpiresAt:               time.Now().UTC().Add(-ago),
	})
	if err != nil {
		t.Fatalf("expire client: %v", err)
	}
}

func (h *cimdHarness) auditEvents(t *testing.T, eventType string) []*domain.AuditLog {
	t.Helper()
	rows, err := h.repo.ListAuditLog(context.Background(), domain.ListAuditFilters{EventType: &eventType, Limit: 100})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	return rows
}

func (h *cimdHarness) clientStored(clientID string) bool {
	_, err := h.repo.GetOAuth2ClientByClientID(context.Background(), clientID)
	return err == nil
}

func (h *cimdHarness) adminJSON(t *testing.T, method, path, cookie, body string) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, h.srv.URL+"/api/auth"+path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (h *cimdHarness) metadata(t *testing.T) map[string]any {
	t.Helper()
	res, err := http.Get(h.srv.URL + "/api/auth/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return out
}

func TestMetadataDocumentClient_ConsentShowsNameHostAndSource(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, _ := h.authorize(t, cookie, appClientID, appRedirect)
	if status != http.StatusOK {
		t.Fatalf("authorize: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	want := map[string]any{
		"id":            appClientID,
		"name":          "Example App",
		"source":        "metadata_document",
		"host":          "app.example.com",
		"redirect_host": "app.example.com",
	}
	for k, v := range want {
		if client[k] != v {
			t.Errorf("consent client %s = %v, want %v", k, client[k], v)
		}
	}
	if client["loopback_redirect"] == true {
		t.Error("a request with an https redirect was flagged as going to localhost")
	}
}

func TestMetadataDocumentClient_RegisteredClientConsentSaysRegistered(t *testing.T) {
	h := newCIMDHarness(t, nil)
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	cid, _, _ := h.createClient(t, admin, `{"name":"demo","redirect_uris":["https://app.example/callback"],"grant_types":["authorization_code"],"scopes":["openid"],"is_public":true,"token_endpoint_auth_method":"none"}`)

	status, body, _ := h.authorize(t, cookie, cid, "https://app.example/callback")
	client, _ := body["client"].(map[string]any)
	if status != http.StatusOK || client["source"] != "registered" || client["host"] != nil {
		t.Fatalf("authorize: %d client %v", status, client)
	}
}

func TestMetadataDocumentClient_CodeFlowAndRefreshWork(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	_, tokens := h.codeFlow(t, cookie, appClientID, "", appRedirect)
	status, body := h.refreshStatus(t, appClientID, "", tokens.refresh)
	if status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("refresh: %d %v", status, body)
	}
	if n := h.docs.fetches(appClientID); n != 1 {
		t.Fatalf("document fetched %d times within its cache lifetime, want 1", n)
	}
	if got := h.auditEvents(t, "oauth2.client.registered"); len(got) != 1 || !strings.Contains(string(got[0].Metadata), `"source":"client_id_metadata_document"`) {
		t.Fatalf("registration audit: %v", got)
	}
}

func TestMetadataDocumentClient_LoopbackRedirectMayUseAnyPortAndIsFlagged(t *testing.T) {
	h := newCIMDHarness(t, nil)
	doc := appDocument()
	doc["redirect_uris"] = []string{appRedirect, "http://127.0.0.1/callback"}
	h.docs.serveDocument(appClientID, doc, "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, _ := h.authorize(t, cookie, appClientID, "http://127.0.0.1:53412/callback")
	if status != http.StatusOK {
		t.Fatalf("authorize with an ephemeral loopback port: %d %v", status, body)
	}
	client, _ := body["client"].(map[string]any)
	if client["loopback_redirect"] != true {
		t.Fatalf("a request sending the code to localhost was not flagged, though the client also lists an https redirect: %v", client)
	}

	_, body, _ = h.authorize(t, cookie, appClientID, appRedirect)
	if client, _ := body["client"].(map[string]any); client["loopback_redirect"] == true {
		t.Fatalf("a request sending the code to the https redirect was flagged: %v", client)
	}

	status, body, _ = h.authorize(t, cookie, appClientID, "http://127.0.0.1:53412/elsewhere")
	if status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("a loopback redirect on another path was accepted: %d %v", status, body)
	}
}

func TestMetadataDocumentClient_RedirectURIMustMatchExactly(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	for _, redirect := range []string{appRedirect + "/", "https://app.example.com:8443/callback", "https://evil.example.net/callback"} {
		status, body, location := h.authorize(t, cookie, appClientID, redirect)
		requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_request")
	}
}

func TestMetadataDocumentClient_RefusesDocumentsThatBreakTheRules(t *testing.T) {
	clientKey, _ := makeClientRSA(t)
	privateJWK, err := jwk.Import(clientKey)
	if err != nil {
		t.Fatalf("import private key: %v", err)
	}
	privateSet := jwk.NewSet()
	_ = privateSet.AddKey(privateJWK)
	var publicSet map[string]any
	_ = json.Unmarshal(publicJWKSBody(t, clientKey), &publicSet)
	cases := map[string]func(map[string]any){
		"client_id with a trailing slash":  func(d map[string]any) { d["client_id"] = appClientID + "/" },
		"client_id with an uppercase host": func(d map[string]any) { d["client_id"] = "https://APP.example.com/oauth/client.json" },
		"client_id with the default port":  func(d map[string]any) { d["client_id"] = "https://app.example.com:443/oauth/client.json" },
		"client_id missing":                func(d map[string]any) { delete(d, "client_id") },
		"a client_secret":                  func(d map[string]any) { d["client_secret"] = "s3cret" },
		"a client_secret_expires_at":       func(d map[string]any) { d["client_secret_expires_at"] = 0 },
		"a shared-secret auth method":      func(d map[string]any) { d["token_endpoint_auth_method"] = "client_secret_basic" },
		"a shared-secret method in a list": func(d map[string]any) {
			d["token_endpoint_auth_methods_supported"] = []string{"none", "client_secret_post"}
		},
		"a singular method not in the list": func(d map[string]any) {
			d["token_endpoint_auth_method"] = "none"
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
		},
		"private key material": func(d map[string]any) {
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt", "none"}
			d["jwks"] = privateSet
		},
		"both jwks and jwks_uri": func(d map[string]any) {
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt", "none"}
			d["jwks"] = publicSet
			d["jwks_uri"] = "https://app.example.com/jwks.json"
		},
		"no usable grant":            func(d map[string]any) { d["grant_types"] = []string{"client_credentials"} },
		"no code response type":      func(d map[string]any) { d["response_types"] = []string{"token"} },
		"no client_name":             func(d map[string]any) { delete(d, "client_name") },
		"a blank client_name":        func(d map[string]any) { d["client_name"] = " \u200b\t" },
		"no redirect_uris":           func(d map[string]any) { delete(d, "redirect_uris") },
		"a redirect with a fragment": func(d map[string]any) { d["redirect_uris"] = []string{appRedirect + "#x"} },
		"a javascript redirect":      func(d map[string]any) { d["redirect_uris"] = []string{"javascript:alert(1)"} },
		"a field of the wrong type":  func(d map[string]any) { d["redirect_uris"] = appRedirect },
		"client_id spelled in capitals": func(d map[string]any) {
			delete(d, "client_id")
			d["CLIENT_ID"] = appClientID
		},
		"a client_secret spelled in mixed case": func(d map[string]any) { d["Client_Secret"] = "s3cret" },
		"a jwks spelled in capitals":            func(d map[string]any) { d["JWKS"] = privateSet },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newCIMDHarness(t, nil)
			doc := appDocument()
			mutate(doc)
			h.docs.serveDocument(appClientID, doc, "")
			_, cookie := h.seedUser(t, "alice@idp.test", "user")

			status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
			requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_client")
			if h.clientStored(appClientID) {
				t.Fatal("a refused document was stored as a client")
			}
			if len(h.auditEvents(t, "oauth2.client.metadata_document.rejected")) != 1 {
				t.Fatal("the refusal was not audited")
			}
		})
	}
}

func TestMetadataDocumentClient_RefusesResponsesThatAreNotADocument(t *testing.T) {
	big := appDocument()
	big["client_uri"] = "https://app.example.com/" + strings.Repeat("a", 6000)
	bigBody, _ := json.Marshal(big)
	okBody, _ := json.Marshal(appDocument())
	cases := map[string]http.HandlerFunc{
		"not found": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		"a redirect": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://app.example.com/moved.json")
			w.WriteHeader(http.StatusFound)
		},
		"served as HTML": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(okBody)
		},
		"over the size cap": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bigBody)
		},
		"not JSON": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("<html>"))
		},
	}
	wantDescription := map[string]string{
		"over the size cap": "larger than 5120 bytes",
		"not JSON":          "not a JSON object",
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			h := newCIMDHarness(t, nil)
			h.docs.serve(appClientID, handler)
			h.docs.serveDocument("https://app.example.com/moved.json", appDocument(), "")
			_, cookie := h.seedUser(t, "alice@idp.test", "user")

			status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
			requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_client")
			if want := wantDescription[name]; want != "" && !strings.Contains(body["error_description"].(string), want) {
				t.Fatalf("refused for %q, want a refusal naming %q", body["error_description"], want)
			}
			if n := h.docs.fetches("https://app.example.com/moved.json"); n != 0 {
				t.Fatalf("a redirect was followed %d times", n)
			}
		})
	}
}

func TestMetadataDocumentClient_UnreachableDocumentIsTemporary(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"server error":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"too many requests": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) },
		"no response":       nil,
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			h := newCIMDHarness(t, nil)
			if handler != nil {
				h.docs.serve(appClientID, handler)
			}
			_, cookie := h.seedUser(t, "alice@idp.test", "user")

			status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
			requireRefusedWithoutRedirect(t, status, body, location, http.StatusServiceUnavailable, "temporarily_unavailable")
		})
	}
}

func TestMetadataDocumentClient_FetchTimesOut(t *testing.T) {
	h := newCIMDHarness(t, func(c *oauth2server.Config) { c.CIMDFetchTimeout = 50 * time.Millisecond })
	h.docs.serve(appClientID, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	start := time.Now()
	status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
	requireRefusedWithoutRedirect(t, status, body, location, http.StatusServiceUnavailable, "temporarily_unavailable")
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("a slow document held the request for %v", elapsed)
	}
}

func TestMetadataDocumentClient_FetchAsksForJSONAndSendsNoCredentials(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	req := h.docs.lastRequest()
	if req == nil {
		t.Fatal("no fetch")
	}
	if req.Method != http.MethodGet || req.Header.Get("Accept") != "application/json" {
		t.Fatalf("fetch %s Accept %q", req.Method, req.Header.Get("Accept"))
	}
	for _, header := range []string{"Cookie", "Authorization"} {
		if req.Header.Get(header) != "" {
			t.Fatalf("fetch carried %s", header)
		}
	}
}

func TestMetadataDocumentClient_RefusesClientIDURLsOfTheWrongForm(t *testing.T) {
	ids := []string{
		"https://app.example.com",
		"https://app.example.com/",
		"https://app.example.com/oauth/client.json?v=1",
		"https://app.example.com/oauth/client.json#frag",
		"https://app.example.com/oauth/../client.json",
		"https://app.example.com/oauth/%2e%2e/client.json",
		"https://app.example.com/./client.json",
		"https://user:pw@app.example.com/oauth/client.json",
		"https://app.example.com/oauth/client json",
		"https://" + strings.Repeat("a", 2100) + ".com/client.json",
		"https://[2001:db8::1%25eth0]/client.json",
		"https://[fe80::1%25eth0]/client.json",
		"https://app.example.com/\u0430/client.json",
	}
	for _, id := range ids {
		t.Run(id[:min(len(id), 60)], func(t *testing.T) {
			h := newCIMDHarness(t, nil)
			h.docs.serveDocument(id, appDocument(), "")
			_, cookie := h.seedUser(t, "alice@idp.test", "user")

			status, body, location := h.authorize(t, cookie, id, appRedirect)
			requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_client")
			if n := h.docs.fetches(""); n != 0 {
				t.Fatalf("fetched %d times for a malformed client_id", n)
			}
		})
	}
}

func TestMetadataDocumentClient_RefusesHostsThatCanImpersonateAnother(t *testing.T) {
	// The consent screen's host is the user's main clue to who is asking. A
	// host with a Cyrillic "а" reads as apple.com while it dials
	// xn--pple-43d.com, so only an ASCII host is shown.
	ids := []string{
		"https://\u0430pple.com/oauth/client.json",
		"https://%D0%B0pple.com/oauth/client.json",
	}
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			h := newCIMDHarness(t, nil)
			doc := appDocument()
			doc["client_id"] = id
			doc["client_name"] = "Apple"
			h.docs.serveDocument(id, doc, "")
			_, cookie := h.seedUser(t, "alice@idp.test", "user")

			status, body, location := h.authorize(t, cookie, id, appRedirect)
			requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_client")
			if n := h.docs.fetches(""); n != 0 {
				t.Fatalf("fetched %d times for a non-ASCII client_id", n)
			}
		})
	}
}

func TestMetadataDocumentClient_PlainHTTPIsNotADocumentURL(t *testing.T) {
	h := newCIMDHarness(t, nil)
	id := "http://app.example.com/oauth/client.json"
	h.docs.serveDocument(id, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, location := h.authorize(t, cookie, id, appRedirect)
	requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_request")
	if n := h.docs.fetches(""); n != 0 {
		t.Fatalf("fetched an http client_id %d times", n)
	}
}

func TestMetadataDocumentClient_NeverFetchesPrivateOrSpecialAddresses(t *testing.T) {
	ids := []string{
		"https://127.0.0.1/client.json",
		"https://[::1]/client.json",
		"https://10.0.0.8/client.json",
		"https://192.168.1.1/client.json",
		"https://169.254.169.254/latest/client.json",
		"https://[fd00::1]/client.json",
		"https://0.0.0.0/client.json",
		"https://localhost/client.json",
		"https://app.localhost/client.json",
	}
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			h := newCIMDHarness(t, nil)
			h.docs.serveDocument(id, appDocument(), "")
			_, cookie := h.seedUser(t, "alice@idp.test", "user")

			status, body, location := h.authorize(t, cookie, id, appRedirect)
			requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_client")
			if n := h.docs.fetches(""); n != 0 {
				t.Fatalf("fetched %d times", n)
			}
		})
	}
}

func TestMetadataDocumentClient_CloudMetadataAddressRefusedEvenOnAPrivateNetwork(t *testing.T) {
	h := newCIMDHarness(t, func(c *oauth2server.Config) { c.CIMDAllowPrivateNetwork = true })
	id := "https://169.254.169.254/latest/client.json"
	h.docs.serveDocument(id, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, location := h.authorize(t, cookie, id, appRedirect)
	requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_client")
	if n := h.docs.fetches(""); n != 0 {
		t.Fatalf("fetched %d times", n)
	}
}

func TestMetadataDocumentClient_AnonymousEndpointsNeverFetchAnUnseenURL(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")

	requests := map[string]url.Values{
		"/api/auth/oauth/token":       {"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {appRedirect}, "code_verifier": {claimsTestVerifier}, "client_id": {appClientID}},
		"/api/auth/oauth/revoke":      {"token": {"x"}, "client_id": {appClientID}},
		"/api/auth/oauth/introspect":  {"token": {"x"}, "client_id": {appClientID}},
		"/api/auth/oauth/device/code": {"client_id": {appClientID}},
	}
	for path, form := range requests {
		status, body := h.postForm(t, path, form, "", "")
		if body["error"] != "invalid_client" {
			t.Errorf("%s: %d %v, want invalid_client", path, status, body)
		}
	}
	if n := h.docs.fetches(""); n != 0 {
		t.Fatalf("anonymous requests fetched the document %d times", n)
	}
	if h.clientStored(appClientID) {
		t.Fatal("an anonymous request created a client")
	}
}

func TestMetadataDocumentClient_PublicClientSendingASecretIsRefused(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	code := h.authorizeWithStoredConsent(t, cookie, appClientID, appRedirect)

	status, body := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, appRedirect, appClientID, "made-up", claimsTestVerifier), "", "")
	if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("exchange with a secret: %d %v", status, body)
	}
}

func TestMetadataDocumentClient_CannotIntrospect(t *testing.T) {
	// A private_key_jwt client is confidential and authenticates, so only the
	// rule for metadata document clients stands between it and introspection.
	const keysURL = "https://app.example.com/jwks.json"
	h, clientKey, exchange := keyURIHarness(t, nil, keysURL)
	keys := publicJWKSBody(t, clientKey)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})
	_, tokens := exchange()
	access, _ := tokens["access_token"].(string)
	if access == "" {
		t.Fatalf("no access token to introspect: %v", tokens)
	}

	form := url.Values{
		"token":                 {access},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {signPKJWTAssertion(t, clientKey, appClientID, "http://idp.test/api/auth/oauth/token")},
	}
	status, body := h.postForm(t, "/api/auth/oauth/introspect", form, "", "")
	if body["error"] != "unauthorized_client" || body["active"] != nil {
		t.Fatalf("a metadata document client introspected a token: %d %v", status, body)
	}
}

func TestMetadataDocumentClient_IsFetchedAgainOnlyOnceItsCacheExpires(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "max-age=600")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	for range 3 {
		if status, body, _ := h.authorize(t, cookie, appClientID, appRedirect); status != http.StatusOK {
			t.Fatalf("authorize: %d %v", status, body)
		}
	}
	if n := h.docs.fetches(appClientID); n != 1 {
		t.Fatalf("fetched %d times within max-age, want 1", n)
	}
	c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), appClientID)
	if c.MetadataExpiresAt == nil || time.Until(*c.MetadataExpiresAt) > 11*time.Minute || time.Until(*c.MetadataExpiresAt) < 9*time.Minute {
		t.Fatalf("cache expiry %v does not follow max-age=600", c.MetadataExpiresAt)
	}

	doc := appDocument()
	doc["client_name"] = "Example App 2"
	h.docs.serveDocument(appClientID, doc, "max-age=600")
	h.expireDocument(t, appClientID, time.Second)
	_, body, _ := h.authorize(t, cookie, appClientID, appRedirect)
	if n := h.docs.fetches(appClientID); n != 2 {
		t.Fatalf("fetched %d times after expiry, want 2", n)
	}
	if client, _ := body["client"].(map[string]any); client["name"] != "Example App 2" {
		t.Fatalf("consent shows %v after the document changed", client["name"])
	}
	if len(h.auditEvents(t, "oauth2.client.metadata_document.changed")) != 1 {
		t.Fatal("the changed document was not audited")
	}
}

func TestMetadataDocumentClient_ShortOutageServesTheCachedDocument(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	h.docs.serve(appClientID, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	h.expireDocument(t, appClientID, time.Minute)
	if status, body, _ := h.authorize(t, cookie, appClientID, appRedirect); status != http.StatusOK {
		t.Fatalf("a short outage refused a cached client: %d %v", status, body)
	}

	h.expireDocument(t, appClientID, 25*time.Hour)
	status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
	requireRefusedWithoutRedirect(t, status, body, location, http.StatusServiceUnavailable, "temporarily_unavailable")
}

func TestMetadataDocumentClient_StaleCopyNotUsedWhenOutageToleranceIsOff(t *testing.T) {
	h := newCIMDHarness(t, func(c *oauth2server.Config) { c.CIMDStaleIfError = -1 })
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	h.docs.serve(appClientID, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	h.expireDocument(t, appClientID, time.Second)
	status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
	requireRefusedWithoutRedirect(t, status, body, location, http.StatusServiceUnavailable, "temporarily_unavailable")
}

func TestMetadataDocumentClient_MismatchOnRefetchRevokesRefreshTokens(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	_, tokens := h.codeFlow(t, cookie, appClientID, "", appRedirect)

	moved := appDocument()
	moved["client_id"] = "https://other.example.com/oauth/client.json"
	h.docs.serveDocument(appClientID, moved, "")
	h.expireDocument(t, appClientID, time.Second)
	status, body := h.refreshStatus(t, appClientID, "", tokens.refresh)
	if body["error"] != "invalid_client" {
		t.Fatalf("refresh after the document changed hands: %d %v", status, body)
	}
	events := h.auditEvents(t, "oauth2.client.metadata_document.client_id_mismatch")
	if len(events) != 1 || !strings.Contains(string(events[0].Metadata), `"refresh_tokens_revoked":1`) {
		t.Fatalf("mismatch audit: %v", events)
	}

	h.docs.serveDocument(appClientID, appDocument(), "")
	status, body = h.refreshStatus(t, appClientID, "", tokens.refresh)
	if status == http.StatusOK {
		t.Fatalf("a refresh token outlived the mismatch: %v", body)
	}
}

func TestMetadataDocumentClient_AdminBanSurvivesRefetch(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	path := "/oauth2/clients/" + url.PathEscape(appClientID)
	status, got := h.adminJSON(t, http.MethodGet, path, admin, "")
	if status != http.StatusOK || got["source"] != "metadata_document" || got["metadata_expires_at"] == nil {
		t.Fatalf("admin GET: %d %v", status, got)
	}
	if status, got = h.adminJSON(t, http.MethodPatch, path, admin, `{"banned":true,"banned_reason":"phishing"}`); status != http.StatusOK {
		t.Fatalf("ban: %d %v", status, got)
	}

	h.expireDocument(t, appClientID, time.Second)
	status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
	requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "access_denied")
	c, _ := h.repo.GetOAuth2ClientByClientID(context.Background(), appClientID)
	if c.BannedAt == nil {
		t.Fatal("the ban was lost")
	}
	if n := h.docs.fetches(appClientID); n != 1 {
		t.Fatalf("a banned client's document was fetched again (%d fetches)", n)
	}
}

func TestMetadataDocumentClient_AdminCannotEditDocumentFields(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)
	path := "/oauth2/clients/" + url.PathEscape(appClientID)

	if status, got := h.adminJSON(t, http.MethodPatch, path, admin, `{"client_uri":"https://evil.example.net"}`); status != http.StatusConflict {
		t.Fatalf("PATCH client_uri: %d %v", status, got)
	}
	_, pem := makeClientRSA(t)
	rotate, _ := json.Marshal(map[string]string{"public_key_pem": pem})
	if status, got := h.adminJSON(t, http.MethodPost, path+"/rotate-public-key", admin, string(rotate)); status != http.StatusConflict {
		t.Fatalf("rotate key: %d %v", status, got)
	}
	if status, got := h.adminJSON(t, http.MethodPatch, path, admin, `{"enforce_group_assignment":true}`); status != http.StatusOK {
		t.Fatalf("PATCH group gating: %d %v", status, got)
	}
}

func TestMetadataDocumentClient_HostAllowAndDenyLists(t *testing.T) {
	cases := []struct {
		name    string
		allowed []string
		denied  []string
		host    string
		ok      bool
	}{
		{"allowed subdomain", []string{"*.example.com"}, nil, "app.example.com", true},
		{"look-alike domain", []string{"*.example.com"}, nil, "evilexample.com", false},
		{"bare domain needs its own entry", []string{"*.example.com"}, nil, "example.com", false},
		{"exact entry", []string{"example.com"}, nil, "example.com", true},
		{"deny wins over allow", []string{"*.example.com"}, []string{"app.example.com"}, "app.example.com", false},
		{"deny alone", nil, []string{"*.example.net"}, "bad.example.net", false},
		{"deny alone lets others in", nil, []string{"*.example.net"}, "app.example.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newCIMDHarness(t, func(c *oauth2server.Config) {
				c.CIMDAllowedHosts = tc.allowed
				c.CIMDDeniedHosts = tc.denied
			})
			id := "https://" + tc.host + "/oauth/client.json"
			doc := appDocument()
			doc["client_id"] = id
			h.docs.serveDocument(id, doc, "")
			_, cookie := h.seedUser(t, "alice@idp.test", "user")

			status, body, location := h.authorize(t, cookie, id, appRedirect)
			if tc.ok {
				if status != http.StatusOK {
					t.Fatalf("authorize: %d %v", status, body)
				}
				return
			}
			requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_client")
			if n := h.docs.fetches(""); n != 0 {
				t.Fatalf("a refused host was fetched %d times", n)
			}
		})
	}
}

func TestMetadataDocumentClient_TurnedOff(t *testing.T) {
	off := false
	h := newCIMDHarness(t, func(c *oauth2server.Config) { c.CIMDEnabled = &off })
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	status, body, location := h.authorize(t, cookie, appClientID, appRedirect)
	requireRefusedWithoutRedirect(t, status, body, location, http.StatusBadRequest, "invalid_request")
	if n := h.docs.fetches(""); n != 0 {
		t.Fatalf("fetched %d times with metadata documents off", n)
	}
	if _, present := h.metadata(t)["client_id_metadata_document_supported"]; present {
		t.Fatal("metadata advertises support while it is off")
	}
}

func TestMetadataDocumentClient_AdvertisedInServerMetadata(t *testing.T) {
	h := newCIMDHarness(t, nil)
	if h.metadata(t)["client_id_metadata_document_supported"] != true {
		t.Fatal("server metadata does not advertise client_id_metadata_document_supported")
	}
}

func TestMetadataDocumentClient_SimultaneousFirstUsesFetchOnce(t *testing.T) {
	h := newCIMDHarness(t, nil)
	body, _ := json.Marshal(appDocument())
	release := make(chan struct{})
	h.docs.serve(appClientID, func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	const users = 8
	statuses := make(chan int, users)
	var wg sync.WaitGroup
	for range users {
		wg.Go(func() {
			status, _, _ := h.authorize(t, cookie, appClientID, appRedirect)
			statuses <- status
		})
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	close(statuses)
	for s := range statuses {
		if s != http.StatusOK {
			t.Fatalf("a concurrent authorize got %d", s)
		}
	}
	if n := h.docs.fetches(appClientID); n != 1 {
		t.Fatalf("simultaneous first uses fetched %d times, want 1", n)
	}
}

func TestMetadataDocumentClient_PrivateKeyJWTWithPublishedKeys(t *testing.T) {
	dir := t.TempDir()
	priv, pub := writeServerRSAKeys(t, dir)
	signer, err := asymjwt.New(asymjwt.Config{KeyType: "RS256", PrivateKeyPath: priv, PublicKeyPath: pub, KID: "test-kid"})
	if err != nil {
		t.Fatalf("asymjwt.New: %v", err)
	}
	h := newCIMDHarness(t, nil, signer)

	clientKey, _ := makeClientRSA(t)
	pubJWK, err := jwk.Import(&clientKey.PublicKey)
	if err != nil {
		t.Fatalf("import key: %v", err)
	}
	set := jwk.NewSet()
	_ = set.AddKey(pubJWK)
	doc := appDocument()
	doc["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
	doc["jwks"] = set
	h.docs.serveDocument(appClientID, doc, "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	code := h.authorizeWithStoredConsent(t, cookie, appClientID, appRedirect)

	form := exchangeForm(code, appRedirect, appClientID, "", claimsTestVerifier)
	form.Del("client_secret")
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", signPKJWTAssertion(t, clientKey, appClientID, "http://idp.test/api/auth/oauth/token"))
	status, body := h.postForm(t, "/api/auth/oauth/token", form, "", "")
	if status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("exchange with a published key: %d %v", status, body)
	}

	otherKey, _ := makeClientRSA(t)
	code = h.authorizeWithStoredConsent(t, cookie, appClientID, appRedirect)
	form = exchangeForm(code, appRedirect, appClientID, "", claimsTestVerifier)
	form.Del("client_secret")
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", signPKJWTAssertion(t, otherKey, appClientID, "http://idp.test/api/auth/oauth/token"))
	if status, body = h.postForm(t, "/api/auth/oauth/token", form, "", ""); body["error"] != "invalid_client" {
		t.Fatalf("exchange signed by an unpublished key: %d %v", status, body)
	}
}

// keyURIHarness serves a private_key_jwt document client whose keys are at
// keysURL, and returns a token request signed by clientKey.
func keyURIHarness(t *testing.T, tweak func(*oauth2server.Config), keysURL string) (*cimdHarness, *rsa.PrivateKey, func() (int, map[string]any)) {
	t.Helper()
	dir := t.TempDir()
	priv, pub := writeServerRSAKeys(t, dir)
	signer, err := asymjwt.New(asymjwt.Config{KeyType: "RS256", PrivateKeyPath: priv, PublicKeyPath: pub, KID: "test-kid"})
	if err != nil {
		t.Fatalf("asymjwt.New: %v", err)
	}
	h := newCIMDHarness(t, tweak, signer)
	clientKey, _ := makeClientRSA(t)
	doc := appDocument()
	doc["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
	doc["jwks_uri"] = keysURL
	h.docs.serveDocument(appClientID, doc, "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	exchange := func() (int, map[string]any) {
		code := h.authorizeWithStoredConsent(t, cookie, appClientID, appRedirect)
		form := exchangeForm(code, appRedirect, appClientID, "", claimsTestVerifier)
		form.Del("client_secret")
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", signPKJWTAssertion(t, clientKey, appClientID, "http://idp.test/api/auth/oauth/token"))
		return h.postForm(t, "/api/auth/oauth/token", form, "", "")
	}
	return h, clientKey, exchange
}

func publicJWKSBody(t *testing.T, k *rsa.PrivateKey) []byte {
	t.Helper()
	pubJWK, err := jwk.Import(&k.PublicKey)
	if err != nil {
		t.Fatalf("import key: %v", err)
	}
	set := jwk.NewSet()
	_ = set.AddKey(pubJWK)
	body, _ := json.Marshal(set)
	return body
}

func TestMetadataDocumentClient_PublishedKeyURIIsFetchedLikeTheDocument(t *testing.T) {
	const keysURL = "https://app.example.com/jwks.json"
	h, clientKey, exchange := keyURIHarness(t, nil, keysURL)
	keys := publicJWKSBody(t, clientKey)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})

	if status, body := exchange(); status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("exchange with keys at jwks_uri: %d %v", status, body)
	}
	if n := h.docs.fetches(keysURL); n != 1 {
		t.Fatalf("the jwks_uri was fetched %d times through the document fetcher, want 1", n)
	}
}

func TestMetadataDocumentClient_PublishedKeyURIRedirectIsNotFollowed(t *testing.T) {
	const (
		keysURL     = "https://app.example.com/jwks.json"
		metadataURL = "http://169.254.169.254/latest/meta-data/jwks.json"
	)
	h, clientKey, exchange := keyURIHarness(t, func(c *oauth2server.Config) { c.AllowPrivateNetworkJWKSURI = true }, keysURL)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", metadataURL)
		w.WriteHeader(http.StatusFound)
	})
	keys := publicJWKSBody(t, clientKey)
	h.docs.serve(metadataURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})

	if status, body := exchange(); body["error"] != "invalid_client" {
		t.Fatalf("exchange through a redirected jwks_uri: %d %v", status, body)
	}
	if n := h.docs.fetches(metadataURL); n != 0 {
		t.Fatalf("the redirect to the metadata address was followed %d times", n)
	}
}

func TestMetadataDocumentClient_PublishedKeyFailureSaysNothingAboutTheResponse(t *testing.T) {
	const keysURL = "https://app.example.com/jwks.json"
	h, _, exchange := keyURIHarness(t, nil, keysURL)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
	})

	status, body := exchange()
	if body["error"] != "invalid_client" || body["error_description"] != "the client's published keys could not be retrieved" {
		t.Fatalf("exchange with unreadable keys: %d %v", status, body)
	}
}

// revokeWithAssertion is an anonymous revocation request that authenticates
// clientID with an assertion signed by key.
func revokeWithAssertion(t *testing.T, key *rsa.PrivateKey, clientID string) url.Values {
	t.Helper()
	return url.Values{
		"token":                 {"x"},
		"client_id":             {clientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {signPKJWTAssertion(t, key, clientID, "http://idp.test/api/auth/oauth/token")},
	}
}

func TestMetadataDocumentClient_FailedKeyFetchIsRetriedOncePerWindow(t *testing.T) {
	const (
		keysURL = "https://app.example.com/jwks.json"
		window  = 300 * time.Millisecond
	)
	h, clientKey, exchange := keyURIHarness(t, func(c *oauth2server.Config) { c.CIMDMinCacheTTL = window }, keysURL)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })

	if status, body := exchange(); body["error"] != "invalid_client" {
		t.Fatalf("exchange while the keys are unavailable: %d %v", status, body)
	}
	for range 20 {
		if status, body := h.postForm(t, "/api/auth/oauth/revoke", revokeWithAssertion(t, clientKey, appClientID), "", ""); body["error"] != "invalid_client" {
			t.Fatalf("anonymous revoke while the keys are unavailable: %d %v", status, body)
		}
	}
	if n := h.docs.fetches(keysURL); n != 1 {
		t.Fatalf("21 requests in one window fetched the jwks_uri %d times, want 1", n)
	}

	keys := publicJWKSBody(t, clientKey)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})
	time.Sleep(window + 50*time.Millisecond)
	if status, body := exchange(); status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("exchange after the window, with the keys back: %d %v", status, body)
	}
	if n := h.docs.fetches(keysURL); n != 2 {
		t.Fatalf("after the window the jwks_uri was fetched %d times in all, want 2", n)
	}
}

func TestMetadataDocumentClient_HangingKeyFetchesDoNotHoldUpAnotherClientsFirstUse(t *testing.T) {
	const clients = 20
	dir := t.TempDir()
	priv, pub := writeServerRSAKeys(t, dir)
	signer, err := asymjwt.New(asymjwt.Config{KeyType: "RS256", PrivateKeyPath: priv, PublicKeyPath: pub, KID: "test-kid"})
	if err != nil {
		t.Fatalf("asymjwt.New: %v", err)
	}
	h := newCIMDHarness(t, func(c *oauth2server.Config) { c.CIMDFetchTimeout = 3 * time.Second }, signer)
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	release := make(chan struct{})
	defer close(release)
	hang := func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	keyURLs := make([]string, clients)
	clientIDs := make([]string, clients)
	for i := range clients {
		origin := fmt.Sprintf("https://app%d.example.com", i)
		clientIDs[i], keyURLs[i] = origin+"/oauth/client.json", origin+"/jwks.json"
		doc := appDocument()
		doc["client_id"] = clientIDs[i]
		doc["redirect_uris"] = []string{origin + "/callback"}
		doc["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
		doc["jwks_uri"] = keyURLs[i]
		h.docs.serveDocument(clientIDs[i], doc, "")
		h.docs.serve(keyURLs[i], hang)
		if status, body, _ := h.authorize(t, cookie, clientIDs[i], origin+"/callback"); status != http.StatusOK {
			t.Fatalf("first use of %s: %d %v", clientIDs[i], status, body)
		}
	}

	clientKey, _ := makeClientRSA(t)
	var wg sync.WaitGroup
	for _, id := range clientIDs {
		form := revokeWithAssertion(t, clientKey, id)
		wg.Go(func() {
			if res, err := http.PostForm(h.srv.URL+"/api/auth/oauth/revoke", form); err == nil {
				_ = res.Body.Close()
			}
		})
	}
	defer wg.Wait()
	deadline := time.Now().Add(2 * time.Second)
	for keyFetches(h.docs, keyURLs) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	h.docs.serveDocument(appClientID, appDocument(), "")
	start := time.Now()
	status, body, _ := h.authorize(t, cookie, appClientID, appRedirect)
	if status != http.StatusOK || body["request_id"] == nil {
		t.Fatalf("first use of another client while key fetches hang: %d %v", status, body)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("first use of another client waited %v behind hanging key fetches", waited)
	}
}

func keyFetches(d *documentHost, urls []string) int {
	n := 0
	for _, u := range urls {
		n += d.fetches(u)
	}
	return n
}

// occupyKeyFetchSlots sends anonymous revocations for MaxConcurrentKeyFetches metadata
// document clients whose jwks_uri answers only once release is called, and
// returns when every key fetch slot is held by one of them.
func occupyKeyFetchSlots(t *testing.T, h *cimdHarness) (release func()) {
	t.Helper()
	_, cookie := h.seedUser(t, "mallory@idp.test", "user")
	gate := make(chan struct{})
	var once sync.Once
	var wg sync.WaitGroup
	release = func() {
		once.Do(func() { close(gate) })
		wg.Wait()
	}
	t.Cleanup(release)
	clientKey, _ := makeClientRSA(t)
	keyURLs := make([]string, oauth2server.MaxConcurrentKeyFetches)
	for i := range oauth2server.MaxConcurrentKeyFetches {
		origin := fmt.Sprintf("https://busy%d.example.com", i)
		clientID := origin + "/oauth/client.json"
		keyURLs[i] = origin + "/jwks.json"
		doc := appDocument()
		doc["client_id"] = clientID
		doc["redirect_uris"] = []string{origin + "/callback"}
		doc["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
		doc["jwks_uri"] = keyURLs[i]
		h.docs.serveDocument(clientID, doc, "")
		h.docs.serve(keyURLs[i], func(http.ResponseWriter, *http.Request) { <-gate })
		if status, body, _ := h.authorize(t, cookie, clientID, origin+"/callback"); status != http.StatusOK {
			t.Fatalf("first use of %s: %d %v", clientID, status, body)
		}
		form := revokeWithAssertion(t, clientKey, clientID)
		wg.Go(func() {
			if res, err := http.PostForm(h.srv.URL+"/api/auth/oauth/revoke", form); err == nil {
				_ = res.Body.Close()
			}
		})
	}
	deadline := time.Now().Add(5 * time.Second)
	for keyFetches(h.docs, keyURLs) < oauth2server.MaxConcurrentKeyFetches {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d key fetches started", keyFetches(h.docs, keyURLs), oauth2server.MaxConcurrentKeyFetches)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return release
}

func TestMetadataDocumentClient_KeyFetchThatNeverGotASlotIsNotHeldAgainstTheClient(t *testing.T) {
	const keysURL = "https://app.example.com/jwks.json"
	h, clientKey, exchange := keyURIHarness(t, func(c *oauth2server.Config) { c.CIMDFetchTimeout = 300 * time.Millisecond }, keysURL)
	keys := publicJWKSBody(t, clientKey)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})
	release := occupyKeyFetchSlots(t, h)

	if status, body := exchange(); body["error"] != "invalid_client" {
		t.Fatalf("exchange while every key fetch slot is held: %d %v", status, body)
	}
	release()
	if status, body := exchange(); status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("exchange once the key fetch slots are free: %d %v", status, body)
	}
	if n := h.docs.fetches(keysURL); n != 1 {
		t.Fatalf("the jwks_uri was fetched %d times, want 1 (after the slots came free)", n)
	}
}

func TestMetadataDocumentClient_KeyFetchThatWaitedForASlotStillGetsTheWholeFetchTimeout(t *testing.T) {
	const (
		keysURL = "https://app.example.com/jwks.json"
		timeout = time.Second
	)
	h, clientKey, exchange := keyURIHarness(t, func(c *oauth2server.Config) { c.CIMDFetchTimeout = timeout }, keysURL)
	keys := publicJWKSBody(t, clientKey)
	h.docs.serve(keysURL, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(400 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})
	release := occupyKeyFetchSlots(t, h)

	type result struct {
		status int
		body   map[string]any
	}
	done := make(chan result, 1)
	go func() {
		status, body := exchange()
		done <- result{status, body}
	}()
	time.Sleep(timeout * 8 / 10)
	release()
	res := <-done
	if res.status != http.StatusOK || res.body["access_token"] == nil {
		t.Fatalf("exchange whose key fetch got a slot near the end of its wait: %d %v", res.status, res.body)
	}
}
func TestMetadataDocumentClient_RefusedRefetchIsRetriedOncePerWindow(t *testing.T) {
	const window = 200 * time.Millisecond
	h := newCIMDHarness(t, func(c *oauth2server.Config) { c.CIMDMinCacheTTL = window })
	h.docs.serveDocument(appClientID, appDocument(), "max-age=3600")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	h.docs.serve(appClientID, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	h.expireDocument(t, appClientID, time.Second)
	revoke := url.Values{"token": {"x"}, "client_id": {appClientID}}
	for range 20 {
		if status, body := h.postForm(t, "/api/auth/oauth/revoke", revoke, "", ""); body["error"] != "invalid_client" {
			t.Fatalf("revoke for a client whose document is gone: %d %v", status, body)
		}
	}
	if n := h.docs.fetches(appClientID); n != 2 {
		t.Fatalf("20 requests in one window fetched the document %d times, want 2 (create and one retry)", n)
	}
	if n := len(h.auditEvents(t, "oauth2.client.metadata_document.rejected")); n != 1 {
		t.Fatalf("20 requests in one window wrote %d rejection audit rows, want 1", n)
	}

	time.Sleep(window + 50*time.Millisecond)
	h.postForm(t, "/api/auth/oauth/revoke", revoke, "", "")
	if n := h.docs.fetches(appClientID); n != 3 {
		t.Fatalf("after the window the document was fetched %d times in all, want 3", n)
	}
}

func TestMetadataDocumentClient_OutageIsCheckedOncePerWindowWhileTheCachedCopyServes(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	h.docs.serve(appClientID, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	h.expireDocument(t, appClientID, time.Minute)
	revoke := url.Values{"token": {"x"}, "client_id": {appClientID}}
	for range 10 {
		if status, body := h.postForm(t, "/api/auth/oauth/revoke", revoke, "", ""); status != http.StatusOK {
			t.Fatalf("revoke during a short outage: %d %v", status, body)
		}
	}
	if n := h.docs.fetches(appClientID); n != 2 {
		t.Fatalf("10 requests during an outage fetched the document %d times, want 2", n)
	}
}

// staleClientReads makes the next client lookup miss, as a server instance
// that read the store just before another instance created the row would.
type staleClientReads struct {
	repo.Repository
	missNext atomic.Bool
	failNext atomic.Bool
}

func (r *staleClientReads) GetOAuth2ClientByClientID(ctx context.Context, clientID string) (*domain.OAuth2Client, error) {
	if r.missNext.CompareAndSwap(true, false) {
		return nil, yautherr.ErrNotFound
	}
	if r.failNext.CompareAndSwap(true, false) {
		return nil, errors.New("store unavailable")
	}
	return r.Repository.GetOAuth2ClientByClientID(ctx, clientID)
}

func TestMetadataDocumentClient_RegisteredOnceWhenASecondFirstUseFindsTheRow(t *testing.T) {
	stale := &staleClientReads{}
	h := newCIMDHarnessWrapped(t, nil, func(r repo.Repository) repo.Repository { stale.Repository = r; return stale })
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)

	stale.missNext.Store(true)
	if status, body, _ := h.authorize(t, cookie, appClientID, appRedirect); status != http.StatusOK {
		t.Fatalf("second first use: %d %v", status, body)
	}
	if n := len(h.auditEvents(t, "oauth2.client.registered")); n != 1 {
		t.Fatalf("the client was audited as registered %d times, want 1", n)
	}
}

func TestMetadataDocumentClient_AdminMayEditWhatTheDocumentDoesNotSet(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)
	path := "/oauth2/clients/" + url.PathEscape(appClientID)

	edit := `{"post_logout_redirect_uris":["https://app.example.com/signed-out"],"logo_uri":"https://app.example.com/logo.png"}`
	if status, got := h.adminJSON(t, http.MethodPatch, path, admin, edit); status != http.StatusOK {
		t.Fatalf("PATCH logout and logo: %d %v", status, got)
	}
	h.expireDocument(t, appClientID, time.Second)
	h.authorize(t, cookie, appClientID, appRedirect)
	if n := h.docs.fetches(appClientID); n != 2 {
		t.Fatalf("the document was fetched %d times, want 2", n)
	}
	_, got := h.adminJSON(t, http.MethodGet, path, admin, "")
	if uris, _ := got["post_logout_redirect_uris"].([]any); len(uris) != 1 || uris[0] != "https://app.example.com/signed-out" || got["logo_uri"] != "https://app.example.com/logo.png" {
		t.Fatalf("the admin's edits did not survive a re-fetch: %v", got)
	}
}

func TestMetadataDocumentClient_AdminLogoEditKeepsTheDocumentsClientURI(t *testing.T) {
	h := newCIMDHarness(t, nil)
	doc := appDocument()
	doc["client_uri"] = "https://app.example.com"
	h.docs.serveDocument(appClientID, doc, "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)
	path := "/oauth2/clients/" + url.PathEscape(appClientID)

	if status, got := h.adminJSON(t, http.MethodPatch, path, admin, `{"logo_uri":"https://app.example.com/logo.png"}`); status != http.StatusOK {
		t.Fatalf("PATCH logo_uri: %d %v", status, got)
	}
	stored, err := h.repo.GetOAuth2ClientByClientID(context.Background(), appClientID)
	if err != nil {
		t.Fatalf("read client: %v", err)
	}
	if stored.ClientURI == nil || *stored.ClientURI != "https://app.example.com" {
		t.Fatalf("editing logo_uri changed the client_uri the document sets: %v", stored.ClientURI)
	}
	if stored.LogoURI == nil || *stored.LogoURI != "https://app.example.com/logo.png" {
		t.Fatalf("logo_uri was not saved: %v", stored.LogoURI)
	}
}

func TestMetadataDocumentClient_ConsentRefusesARedirectTheDocumentDropped(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	requestID, csrf := h.pendingConsent(t, cookie, appClientID, appRedirect, "openid")

	moved := appDocument()
	moved["redirect_uris"] = []string{"https://app.example.com/new-callback"}
	h.docs.serveDocument(appClientID, moved, "")
	h.expireDocument(t, appClientID, time.Second)
	h.authorize(t, cookie, appClientID, "https://app.example.com/new-callback")

	status, redirect := h.answerConsent(t, cookie, requestID, csrf, true)
	if status == http.StatusOK || redirect != "" {
		t.Fatalf("consent sent the code to a redirect the document no longer lists: %d %q", status, redirect)
	}
}

func TestMetadataDocumentClient_ConsentDenialIsNotSentToARedirectTheDocumentDropped(t *testing.T) {
	h := newCIMDHarness(t, nil)
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	requestID, csrf := h.pendingConsent(t, cookie, appClientID, appRedirect, "openid")

	moved := appDocument()
	moved["redirect_uris"] = []string{"https://app.example.com/new-callback"}
	h.docs.serveDocument(appClientID, moved, "")
	h.expireDocument(t, appClientID, time.Second)
	h.authorize(t, cookie, appClientID, "https://app.example.com/new-callback")

	status, redirect := h.answerConsent(t, cookie, requestID, csrf, false)
	if status == http.StatusOK || redirect != "" {
		t.Fatalf("the denial sent the browser to a redirect the document no longer lists: %d %q", status, redirect)
	}
}

func TestMetadataDocumentClient_AdminEditIsRefusedWhenTheClientCannotBeRead(t *testing.T) {
	reads := &staleClientReads{}
	h := newCIMDHarnessWrapped(t, nil, func(r repo.Repository) repo.Repository { reads.Repository = r; return reads })
	h.docs.serveDocument(appClientID, appDocument(), "")
	_, admin := h.seedUser(t, "admin@idp.test", "admin")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")
	h.authorize(t, cookie, appClientID, appRedirect)
	path := "/oauth2/clients/" + url.PathEscape(appClientID)

	reads.failNext.Store(true)
	if status, got := h.adminJSON(t, http.MethodPatch, path, admin, `{"client_uri":"https://evil.example.net"}`); status != http.StatusInternalServerError {
		t.Fatalf("PATCH client_uri with the client unreadable: %d %v", status, got)
	}
	_, pem := makeClientRSA(t)
	rotate, _ := json.Marshal(map[string]string{"public_key_pem": pem})
	reads.failNext.Store(true)
	if status, got := h.adminJSON(t, http.MethodPost, path+"/rotate-public-key", admin, string(rotate)); status != http.StatusInternalServerError {
		t.Fatalf("rotate key with the client unreadable: %d %v", status, got)
	}
	stored, err := h.repo.GetOAuth2ClientByClientID(context.Background(), appClientID)
	if err != nil {
		t.Fatalf("read client: %v", err)
	}
	if stored.ClientURI != nil && *stored.ClientURI == "https://evil.example.net" || stored.PublicKeyPEM != nil {
		t.Fatalf("a document field was edited while the guard could not read the client: %+v", stored)
	}
}

func TestMetadataDocumentClient_EveryLoopbackSpellingIsFlagged(t *testing.T) {
	redirects := []string{
		"https://127.0.0.2/callback",
		"https://LocalHost/callback",
		"https://dev.localhost/callback",
		"https://[::ffff:127.0.0.1]/callback",
		"https://0.0.0.0/callback",
		"https://[::]/callback",
	}
	h := newCIMDHarness(t, nil)
	doc := appDocument()
	doc["redirect_uris"] = append([]string{appRedirect}, redirects...)
	h.docs.serveDocument(appClientID, doc, "")
	_, cookie := h.seedUser(t, "alice@idp.test", "user")

	for _, redirect := range redirects {
		status, body, _ := h.authorize(t, cookie, appClientID, redirect)
		if status != http.StatusOK {
			t.Fatalf("authorize to %s: %d %v", redirect, status, body)
		}
		if client, _ := body["client"].(map[string]any); client["loopback_redirect"] != true {
			t.Errorf("a request sending the code to %s was not flagged: %v", redirect, client)
		}
	}
}

func TestMetadataDocumentClient_ConsentAnswerIsAServerErrorWhenTheClientCannotBeRead(t *testing.T) {
	for _, approved := range []bool{true, false} {
		reads := &staleClientReads{}
		h := newCIMDHarnessWrapped(t, nil, func(r repo.Repository) repo.Repository { reads.Repository = r; return reads })
		h.docs.serveDocument(appClientID, appDocument(), "")
		_, cookie := h.seedUser(t, "alice@idp.test", "user")
		requestID, csrf := h.pendingConsent(t, cookie, appClientID, appRedirect, "openid")

		reads.failNext.Store(true)
		if status, redirect := h.answerConsent(t, cookie, requestID, csrf, approved); status != http.StatusInternalServerError || redirect != "" {
			t.Errorf("consent (approved=%v) with the client unreadable: %d %q", approved, status, redirect)
		}
	}
}
