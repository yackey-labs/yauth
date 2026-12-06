package ssooidc_test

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
	"github.com/yackey-labs/yauth/plugins/asymjwt"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/oauth2server"
	"github.com/yackey-labs/yauth/plugins/ssooidc"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// rpKeyPublisher serves an RP issuer's OIDC discovery document and JWKS for
// keyCfg, which is what an OP fetches to verify the RP's signed requests.
func rpKeyPublisher(t *testing.T, keyCfg asymjwt.Config) *httptest.Server {
	t.Helper()
	signer, err := asymjwt.NewSigner(keyCfg)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(jwks) })
	return srv
}

// opTrusting is a yauth OP mounted at /api/auth whose issuer includes that
// mount, and which also serves its RFC 8414 metadata at the server root, as
// the example deployment does. It trusts rpIssuer for software_statement
// registration and returns an admin API key for the guided handshake.
func opTrusting(t *testing.T, rpIssuer string) (srv *httptest.Server, adminKey string) {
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
	if err := r.CreateAPIKey(t.Context(), domain.NewAPIKey{ID: uuid.NewString(), UserID: &adminID, KeyPrefix: gen.Prefix, KeyHash: gen.Hash, Name: "op-admin", Role: &role, CreatedByUserID: adminID, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ya, err := yauth.New(r, cfg).
		WithJWTSecret([]byte("test-only-jwt-secret-please-change-32b")).
		WithPlugin(bearer.New(bearer.Config{})).
		WithPlugin(apikey.New(apikey.Config{})).
		WithPlugin(oauth2server.New(oauth2server.Config{
			Issuer:                     srv.URL + "/api/auth",
			DCREnabled:                 true,
			DCRTrustedIssuers:          []string{rpIssuer},
			AllowPrivateNetworkJWKSURI: true,
			DCRTrustedIssuerHTTPClient: http.DefaultClient,
		})).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	mux.Handle("/.well-known/oauth-authorization-server", ya.Router())
	return srv, gen.Plaintext
}

func postJSON(t *testing.T, rawURL, apiKey, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(body))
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

func TestSignSoftwareStatement_RegistersOneClientAtATrustingOP(t *testing.T) {
	keyCfg := newRSAKeyConfig(t)
	rp := rpKeyPublisher(t, keyCfg)
	op, _ := opTrusting(t, rp.URL)
	signer, err := asymjwt.NewSigner(keyCfg)
	if err != nil {
		t.Fatal(err)
	}

	stmt, err := ssooidc.SignSoftwareStatement(signer, rp.URL, op.URL+"/api/auth", []string{"https://app.test/api/auth/sso/callback"}, "My App", "openid email", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"software_statement":"` + stmt + `"}`

	if code, out := postJSON(t, op.URL+"/api/auth/oauth/register", "", body); code != http.StatusCreated {
		t.Fatalf("register: status = %d, want 201; body=%v", code, out)
	}
	if code, out := postJSON(t, op.URL+"/api/auth/oauth/register", "", body); code != http.StatusForbidden {
		t.Fatalf("replay: status = %d, want 403; body=%v", code, out)
	}
}

// The request the RP's guided start signs knows the OP only by its base URL;
// the OP must still recognise it as addressed to itself, and approve it once.
func TestFederateStart_RequestIsAcceptedOnceByTheOP(t *testing.T) {
	keyCfg := newRSAKeyConfig(t)
	rpIssuer := rpKeyPublisher(t, keyCfg)
	rp, _, rpAdminKey, _ := rpWithSignerAs(t, rpIssuer.URL, keyCfg)
	op, opAdminKey := opTrusting(t, "https://unrelated.test")

	res := getWithKey(t, rp.URL+"/api/auth/sso/federate/start?idp="+url.QueryEscape(op.URL)+"&name=central", rpAdminKey)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("start: status = %d, want 302", res.StatusCode)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	body := `{"federation_request":"` + loc.Query().Get("req") + `"}`

	if code, out := postJSON(t, op.URL+"/api/auth/federate/review", opAdminKey, body); code != http.StatusOK {
		t.Fatalf("review: status = %d, want 200; body=%v", code, out)
	}
	if code, out := postJSON(t, op.URL+"/api/auth/federate/approve", opAdminKey, body); code != http.StatusOK {
		t.Fatalf("approve: status = %d, want 200; body=%v", code, out)
	}
	if code, out := postJSON(t, op.URL+"/api/auth/federate/approve", opAdminKey, body); code != http.StatusBadRequest {
		t.Fatalf("second approve: status = %d, want 400; body=%v", code, out)
	}
}

// The discovery URL an admin pastes need not reveal the IdP's issuer: here the
// document sits at the server root while the issuer carries /api/auth. The
// statement must still be addressed to the issuer the IdP publishes.
func TestAdminFederate_AddressesTheStatementToTheIssuerTheIdPPublishes(t *testing.T) {
	keyCfg := newRSAKeyConfig(t)
	rpIssuer := rpKeyPublisher(t, keyCfg)
	rp, rpRepo, rpAdminKey, _ := rpWithSignerAs(t, rpIssuer.URL, keyCfg)
	op, _ := opTrusting(t, rpIssuer.URL)

	admin, err := rpRepo.GetUserByEmail(t.Context(), "admin@rp.test")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	orgID := uuid.NewString()
	if _, err := rpRepo.CreateOrganization(t.Context(), domain.NewOrganization{ID: orgID, Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := rpRepo.CreateMembership(t.Context(), domain.NewMembership{
		ID: uuid.NewString(), OrganizationID: orgID, UserID: admin.ID, Role: "admin",
		Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now, OwnerRoleAuthorized: true,
	}); err != nil {
		t.Fatal(err)
	}

	body := `{"discovery_url":"` + op.URL + `/.well-known/oauth-authorization-server","name":"central"}`
	if code, out := postJSON(t, rp.URL+"/api/auth/organizations/"+orgID+"/sso/federate", rpAdminKey, body); code != http.StatusCreated {
		t.Fatalf("federate: status = %d, want 201; body=%v", code, out)
	}
}

func TestFederate_SignsNothingForAnIssuerOnAnotherOrigin(t *testing.T) {
	registered := false
	mux := http.NewServeMux()
	idp := httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "https://other-idp.test/api/auth", "registration_endpoint": idp.URL + "/register"})
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, _ *http.Request) {
		registered = true
		w.WriteHeader(http.StatusForbidden)
	})

	signed := false
	_, err := ssooidc.Federate(t.Context(), memrepo.New(), [32]byte{}, ssooidc.FederateInput{
		DiscoveryURL:   idp.URL + "/.well-known/oauth-authorization-server",
		OrganizationID: uuid.NewString(),
		ConnectionName: "central",
		RedirectURI:    "https://app.test/api/auth/sso/callback",
		HTTPClient:     http.DefaultClient,
		SignStatement: func(string) (string, error) {
			signed = true
			return "stmt", nil
		},
	})
	if err == nil {
		t.Fatal("Federate succeeded with an issuer on another origin")
	}
	if signed || registered {
		t.Fatalf("signed=%v registered=%v, want neither", signed, registered)
	}
}
