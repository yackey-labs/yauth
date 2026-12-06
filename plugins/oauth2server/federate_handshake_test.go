package oauth2server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugins/apikey"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/oauth2server"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// opIssuer is the issuer opServerWithAdmin runs as, and therefore the audience
// a federation_request for it must name.
const opIssuer = "http://op.test"

// federationRequestClaims is a well-formed guided-federation request for
// opServerWithAdmin.
func federationRequestClaims(iss, returnURI string, redirectURIs []string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":           iss,
		"aud":           []string{opIssuer},
		"iat":           now.Unix(),
		"exp":           now.Add(10 * time.Minute).Unix(),
		"jti":           uuid.NewString(),
		"token_use":     "federation_request",
		"redirect_uris": redirectURIs,
		"client_name":   "Peer App",
		"scope":         "openid email profile groups",
		"return_uri":    returnURI,
	}
}

// signFederationRequest signs a guided-federation request with the peer's key.
func (p *peerIssuer) signFederationRequest(t *testing.T, iss, returnURI string, redirectURIs []string) string {
	t.Helper()
	return p.signClaims(t, federationRequestClaims(iss, returnURI, redirectURIs))
}

// opServerWithAdmin builds an OP (DCR + handshake routes) with an admin api-key.
func opServerWithAdmin(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	r := memrepo.New()
	cfg := yauth.NewDefaultConfig()
	cfg.AllowAdminMachineCallers = true
	now := time.Now().UTC()
	adminID := uuid.NewString()
	if _, err := r.CreateUser(t.Context(), domain.NewUser{ID: adminID, Email: "admin@op.test", Role: "admin", EmailVerified: true, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	gen, err := apikey.GenerateKey("yak")
	if err != nil {
		t.Fatal(err)
	}
	role := "admin"
	if err := r.CreateAPIKey(t.Context(), domain.NewAPIKey{ID: uuid.NewString(), UserID: &adminID, KeyPrefix: gen.Prefix, KeyHash: gen.Hash, Name: "test", Role: &role, CreatedByUserID: adminID, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	ya, err := yauth.New(r, cfg).
		WithJWTSecret([]byte("test-only-jwt-secret-please-change-32b")).
		WithPlugin(bearer.New(bearer.Config{})).
		WithPlugin(apikey.New(apikey.Config{})).
		WithPlugin(oauth2server.New(oauth2server.Config{Issuer: opIssuer, BasePath: "/api/auth", DCREnabled: true, AllowPrivateNetworkJWKSURI: true})).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, gen.Plaintext
}

func postFed(t *testing.T, srv *httptest.Server, path, apiKey, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-Api-Key", apiKey)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// Full OP handshake: review → approve (mints client + grant) → redeem (creds),
// and the grant is single-use.
func TestFederateHandshake_ApproveRedeem(t *testing.T) {
	peer := newPeerIssuer(t)
	op, adminKey := opServerWithAdmin(t)
	reqJWT := peer.signFederationRequest(t, peer.srv.URL, "https://app.test/api/auth/sso/federate/return", []string{"https://app.test/api/auth/sso/callback"})
	jsonReq := `{"federation_request":"` + reqJWT + `"}`

	code, out := postFed(t, op, "/api/auth/federate/review", adminKey, jsonReq)
	if code != http.StatusOK || out["client_name"] != "Peer App" {
		t.Fatalf("review: status=%d out=%v", code, out)
	}

	code, out = postFed(t, op, "/api/auth/federate/approve", adminKey, jsonReq)
	if code != http.StatusOK {
		t.Fatalf("approve: status=%d out=%v", code, out)
	}
	ru, _ := out["redirect_url"].(string)
	if !strings.HasPrefix(ru, "https://app.test/api/auth/sso/federate/return?") {
		t.Fatalf("redirect_url = %q", ru)
	}
	u, _ := url.Parse(ru)
	grant := u.Query().Get("grant")
	if grant == "" {
		t.Fatalf("no grant in redirect_url")
	}

	code, out = postFed(t, op, "/api/auth/federate/redeem", "", `{"grant":"`+grant+`"}`)
	if code != http.StatusOK || out["client_id"] == nil || out["client_secret"] == nil {
		t.Fatalf("redeem: status=%d out=%v", code, out)
	}
	// Single-use: second redeem fails.
	code, _ = postFed(t, op, "/api/auth/federate/redeem", "", `{"grant":"`+grant+`"}`)
	if code == http.StatusOK {
		t.Fatalf("grant redeemed twice (should be single-use)")
	}
}

// Approve requires admin auth.
func TestFederateHandshake_ApproveRequiresAdmin(t *testing.T) {
	peer := newPeerIssuer(t)
	op, _ := opServerWithAdmin(t)
	reqJWT := peer.signFederationRequest(t, peer.srv.URL, "https://app.test/return", []string{"https://app.test/cb"})
	code, _ := postFed(t, op, "/api/auth/federate/approve", "", `{"federation_request":"`+reqJWT+`"}`)
	if code == http.StatusOK {
		t.Fatalf("approve without admin returned 200")
	}
}

func sendFed(t *testing.T, srv *httptest.Server, method, path, apiKey, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Api-Key", apiKey)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close() //nolint:errcheck
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// An admin's approval vouches for the peer's launch link, so a later admin
// edit of another launch field keeps it rather than clearing it as unvetted.
func TestFederateHandshake_ApprovedLaunchLinkSurvivesAnAdminEdit(t *testing.T) {
	peer := newPeerIssuer(t)
	op, adminKey := opServerWithAdmin(t)
	claims := federationRequestClaims(peer.srv.URL, "https://app.test/api/auth/sso/federate/return", []string{"https://app.test/api/auth/sso/callback"})
	claims["initiate_login_uri"] = "https://app.test/login"
	jsonReq := `{"federation_request":"` + peer.signClaims(t, claims) + `"}`

	code, out := postFed(t, op, "/api/auth/federate/approve", adminKey, jsonReq)
	if code != http.StatusOK {
		t.Fatalf("approve: status=%d out=%v", code, out)
	}
	u, _ := url.Parse(out["redirect_url"].(string))
	code, out = postFed(t, op, "/api/auth/federate/redeem", "", `{"grant":"`+u.Query().Get("grant")+`"}`)
	if code != http.StatusOK {
		t.Fatalf("redeem: status=%d out=%v", code, out)
	}
	clientPath := "/api/auth/oauth2/clients/" + url.PathEscape(out["client_id"].(string))

	if code, out := sendFed(t, op, http.MethodPatch, clientPath, adminKey, `{"logo_uri":"https://app.test/logo.png"}`); code != http.StatusOK {
		t.Fatalf("patch logo: status=%d out=%v", code, out)
	}
	code, out = sendFed(t, op, http.MethodGet, clientPath, adminKey, "")
	if code != http.StatusOK || out["initiate_login_uri"] != "https://app.test/login" {
		t.Fatalf("after the edit: status=%d initiate_login_uri=%v", code, out["initiate_login_uri"])
	}
}
