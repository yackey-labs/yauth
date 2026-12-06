package oauth2server_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/repo/memrepo"
)

func clientCount(t *testing.T, r *memrepo.Repo) int {
	t.Helper()
	clients, err := r.ListOAuth2Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(clients)
}

// A trusted issuer signs many JWTs that are not software statements: its own
// id_tokens and access tokens. None of them may authorize a registration, and
// neither may a statement that is unbounded, aimed at another server, or
// carries nothing to burn against replay.
func TestTrustedDCR_RefusesJWTsThatAreNotStatementsForThisServer(t *testing.T) {
	cases := map[string]func(c map[string]any){
		"id_token shaped": func(c map[string]any) {
			delete(c, "token_use")
			c["aud"] = []string{"some-other-rp"}
			c["sub"] = "some-user"
			c["email"] = "u@peer.test"
		},
		"access token":                  func(c map[string]any) { c["token_use"] = "access" },
		"no statement type":             func(c map[string]any) { delete(c, "token_use") },
		"federation request type":       func(c map[string]any) { c["token_use"] = "federation_request" },
		"no audience":                   func(c map[string]any) { delete(c, "aud") },
		"audience names another server": func(c map[string]any) { c["aud"] = []string{"https://other-idp.test"} },
		"no expiry":                     func(c map[string]any) { delete(c, "exp") },
		"expiry beyond the cap":         func(c map[string]any) { c["exp"] = time.Now().Add(2 * time.Hour).Unix() },
		"no jti":                        func(c map[string]any) { delete(c, "jti") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			peer := newPeerIssuer(t)
			srv, r := trustedDCRServer(t, []string{peer.srv.URL})
			claims := statementClaims(peer.srv.URL, []string{"https://app.test/cb"})
			mutate(claims)

			code, out := postRegister(t, srv, `{"software_statement":"`+peer.signClaims(t, claims)+`",
				"redirect_uris":["https://evil.example/cb"],
				"grant_types":["client_credentials","authorization_code"],
				"client_name":"Payroll (official)",
				"scope":"openid admin billing:write"}`)
			if code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body=%v", code, out)
			}
			if n := clientCount(t, r); n != 0 {
				t.Fatalf("a refused statement still created %d client(s)", n)
			}
		})
	}
}

func TestTrustedDCR_AcceptsStatementNamingIssuerPlusBasePath(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, _ := trustedDCRServer(t, []string{peer.srv.URL})
	claims := statementClaims(peer.srv.URL, []string{"https://app.test/cb"})
	claims["aud"] = trustedDCRIssuer + "/api/auth"

	if code, out := postRegister(t, srv, `{"software_statement":"`+peer.signClaims(t, claims)+`"}`); code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%v", code, out)
	}
}

func TestTrustedDCR_RefusesReplayedStatement(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, r := trustedDCRServer(t, []string{peer.srv.URL})
	body := `{"software_statement":"` + peer.sign(t, peer.srv.URL, []string{"https://app.test/cb"}) + `"}`

	if code, out := postRegister(t, srv, body); code != http.StatusCreated {
		t.Fatalf("first use: status = %d, want 201; body=%v", code, out)
	}
	if code, out := postRegister(t, srv, body); code != http.StatusForbidden {
		t.Fatalf("replay: status = %d, want 403; body=%v", code, out)
	}
	if n := clientCount(t, r); n != 1 {
		t.Fatalf("clients = %d, want 1", n)
	}
}

func TestTrustedDCR_RefusedRegistrationLeavesStatementUsable(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, r := trustedDCRServer(t, []string{peer.srv.URL})
	stmt := peer.sign(t, peer.srv.URL, []string{"https://app.test/cb"})

	if code, out := postRegister(t, srv, `{"software_statement":"`+stmt+`","logo_uri":"not a url"}`); code != http.StatusBadRequest {
		t.Fatalf("bad body: status = %d, want 400; body=%v", code, out)
	}
	if code, out := postRegister(t, srv, `{"software_statement":"`+stmt+`"}`); code != http.StatusCreated {
		t.Fatalf("corrected body: status = %d, want 201; body=%v", code, out)
	}
	if n := clientCount(t, r); n != 1 {
		t.Fatalf("clients = %d, want 1", n)
	}
}

func TestTrustedDCR_SimultaneousPresentationsRegisterOneClient(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, r := trustedDCRServer(t, []string{peer.srv.URL})
	body := `{"software_statement":"` + peer.sign(t, peer.srv.URL, []string{"https://app.test/cb"}) + `"}`

	const attempts = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range attempts {
		wg.Go(func() {
			<-start
			postRegister(t, srv, body)
		})
	}
	close(start)
	wg.Wait()
	if n := clientCount(t, r); n != 1 {
		t.Fatalf("clients = %d, want 1", n)
	}
}

func TestTrustedDCR_RefusesMalformedSignedGrantTypes(t *testing.T) {
	for name, grants := range map[string]any{
		"string":            "client_credentials",
		"non-string member": []any{"authorization_code", 7},
	} {
		t.Run(name, func(t *testing.T) {
			peer := newPeerIssuer(t)
			srv, r := trustedDCRServer(t, []string{peer.srv.URL})
			claims := statementClaims(peer.srv.URL, []string{"https://app.test/cb"})
			claims["grant_types"] = grants

			if code, out := postRegister(t, srv, `{"software_statement":"`+peer.signClaims(t, claims)+`"}`); code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body=%v", code, out)
			}
			if n := clientCount(t, r); n != 0 {
				t.Fatalf("clients = %d, want 0", n)
			}
		})
	}
}

// RFC 7591 §2.3: values in the software statement take precedence over the
// same fields in the request body.
func TestTrustedDCR_SignedMetadataOverridesRequestBody(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, _ := trustedDCRServer(t, []string{peer.srv.URL})
	claims := statementClaims(peer.srv.URL, []string{"https://app.test/cb"})
	claims["grant_types"] = []string{"authorization_code", "refresh_token"}

	code, out := postRegister(t, srv, `{"software_statement":"`+peer.signClaims(t, claims)+`",
		"redirect_uris":["https://evil.example/cb"],
		"grant_types":["client_credentials"],
		"client_name":"Payroll (official)",
		"scope":"openid admin billing:write"}`)
	if code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%v", code, out)
	}
	if got := out["redirect_uris"].([]any); len(got) != 1 || got[0] != "https://app.test/cb" {
		t.Errorf("redirect_uris = %v, want the signed value", got)
	}
	if out["client_name"] != "Peer App" {
		t.Errorf("client_name = %v, want the signed value", out["client_name"])
	}
	if out["scope"] != "openid email" {
		t.Errorf("scope = %v, want the signed value", out["scope"])
	}
	if got := out["grant_types"].([]any); len(got) != 2 || got[0] != "authorization_code" || got[1] != "refresh_token" {
		t.Errorf("grant_types = %v, want the signed value", got)
	}

	f := url.Values{}
	f.Set("grant_type", "client_credentials")
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/auth/oauth/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(out["client_id"].(string), out["client_secret"].(string))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode == http.StatusOK {
		t.Fatal("a client_credentials grant requested only in the unsigned body minted a token")
	}
}

func TestTrustedDCR_RefusesStatementWithoutRedirectURIs(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, r := trustedDCRServer(t, []string{peer.srv.URL})
	claims := statementClaims(peer.srv.URL, nil)
	delete(claims, "redirect_uris")

	code, out := postRegister(t, srv, `{"software_statement":"`+peer.signClaims(t, claims)+`","redirect_uris":["https://evil.example/cb"]}`)
	if code == http.StatusCreated {
		t.Fatalf("registered redirect_uris the statement never signed: %v", out)
	}
	if n := clientCount(t, r); n != 0 {
		t.Fatalf("clients = %d, want 0", n)
	}
}

// Grants that mint tokens with no user in the loop, or deliver them to
// whoever polls, need an administrator. A trusted issuer stands in for one
// only for grants it signed.
func TestTrustedDCR_GrantsBeyondUserDelegationMustBeSigned(t *testing.T) {
	peer := newPeerIssuer(t)
	srv, _ := trustedDCRServer(t, []string{peer.srv.URL})

	unsigned := peer.sign(t, peer.srv.URL, []string{"https://app.test/cb"})
	code, out := postRegister(t, srv, `{"software_statement":"`+unsigned+`","grant_types":["client_credentials"]}`)
	if code == http.StatusCreated {
		t.Fatalf("an unsigned client_credentials request registered: %v", out)
	}

	claims := statementClaims(peer.srv.URL, []string{"https://app.test/cb"})
	claims["grant_types"] = []string{"client_credentials"}
	code, out = postRegister(t, srv, `{"software_statement":"`+peer.signClaims(t, claims)+`"}`)
	if code != http.StatusCreated {
		t.Fatalf("a signed client_credentials grant: status = %d, want 201; body=%v", code, out)
	}
}

func TestFederateHandshake_RefusesJWTsThatAreNotFederationRequests(t *testing.T) {
	cases := map[string]func(c map[string]any){
		"software statement type":       func(c map[string]any) { c["token_use"] = "software_statement" },
		"no statement type":             func(c map[string]any) { delete(c, "token_use") },
		"audience names another server": func(c map[string]any) { c["aud"] = []string{"https://other-idp.test"} },
		"no expiry":                     func(c map[string]any) { delete(c, "exp") },
		"expiry beyond the cap":         func(c map[string]any) { c["exp"] = time.Now().Add(2 * time.Hour).Unix() },
		"no jti":                        func(c map[string]any) { delete(c, "jti") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			peer := newPeerIssuer(t)
			op, adminKey := opServerWithAdmin(t)
			claims := federationRequestClaims(peer.srv.URL, "https://app.test/return", []string{"https://app.test/cb"})
			mutate(claims)
			body := `{"federation_request":"` + peer.signClaims(t, claims) + `"}`

			for _, path := range []string{"/api/auth/federate/review", "/api/auth/federate/approve"} {
				if code, out := postFed(t, op, path, adminKey, body); code != http.StatusBadRequest {
					t.Fatalf("%s: status = %d, want 400; body=%v", path, code, out)
				}
			}
		})
	}
}

// Review shows the request to the admin and may run any number of times;
// approval mints a client and must happen once per request.
func TestFederateHandshake_ApprovesEachRequestOnce(t *testing.T) {
	peer := newPeerIssuer(t)
	op, adminKey := opServerWithAdmin(t)
	body := `{"federation_request":"` + peer.signFederationRequest(t, peer.srv.URL, "https://app.test/return", []string{"https://app.test/cb"}) + `"}`

	for range 2 {
		if code, out := postFed(t, op, "/api/auth/federate/review", adminKey, body); code != http.StatusOK {
			t.Fatalf("review: status = %d, want 200; body=%v", code, out)
		}
	}
	if code, out := postFed(t, op, "/api/auth/federate/approve", adminKey, body); code != http.StatusOK {
		t.Fatalf("first approve: status = %d, want 200; body=%v", code, out)
	}
	if code, out := postFed(t, op, "/api/auth/federate/approve", adminKey, body); code != http.StatusBadRequest {
		t.Fatalf("second approve: status = %d, want 400; body=%v", code, out)
	}
}
