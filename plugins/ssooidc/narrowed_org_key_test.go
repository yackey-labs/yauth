package ssooidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/humaapi"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

func orgKeyCaller(orgID, role string, permissions []string) *domain.AuthUser {
	creator := uuid.NewString()
	p := domain.NewServiceAccountPrincipal(orgID, uuid.NewString(), creator)
	if role != "" {
		p.Role = &role
	}
	p.Scopes = permissions
	return &domain.AuthUser{User: domain.User{ID: creator}, Method: domain.AuthMethodServiceAccount, Principal: p}
}

func adminGrant() []string {
	var out []string
	for _, p := range auth.DefaultPermissions(auth.RoleAdmin).List() {
		out = append(out, string(p))
	}
	return out
}

type orgKeyEnv struct {
	srv  *httptest.Server
	repo repo.Repository
	p    *ssoOIDCPlugin
}

func newOrgKeyEnv(t *testing.T, au *domain.AuthUser) *orgKeyEnv {
	t.Helper()
	p := newPlugin(t)
	r := memrepo.New()
	mux := http.NewServeMux()
	host := newFakeHost(r, "")
	host.mw.AddResolver(&stubResolver{user: au})
	p.Routes(host, mux, humaapi.New(mux), "")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	host.base = srv.URL
	return &orgKeyEnv{srv: srv, repo: r, p: p}
}

func (e *orgKeyEnv) seedConnection(t *testing.T, orgID, defaultRole string, groupToRole map[string]string) string {
	t.Helper()
	cfg := OidcConnectionConfig{
		DiscoveryURL:  "https://idp.example/.well-known/openid-configuration",
		ClientID:      "rp-1",
		ClientSecret:  "rp-secret",
		ClaimMappings: ClaimMappings{Email: "email", Groups: "groups", GroupToRole: groupToRole},
	}
	raw, err := marshalOidcConfig(e.p.cfg.EncryptionKey, cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	c, err := e.repo.CreateSsoConnection(context.Background(), domain.NewSsoConnection{
		ID: uuid.NewString(), OrganizationID: orgID, Kind: domain.ConnectionKindOIDCClient,
		Name: "Okta", Status: domain.ConnectionStatusActive, Config: raw,
		JitProvisioningEnabled: true, DefaultRoleOnJit: defaultRole, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c.ID
}

func (e *orgKeyEnv) connectionCount(t *testing.T, orgID string) int {
	t.Helper()
	conns, err := e.repo.ListSsoConnectionsByOrg(context.Background(), orgID)
	if err != nil {
		t.Fatal(err)
	}
	return len(conns)
}

func TestSSOConnectionAdminHonoursAnOrgKeysPermissionList(t *testing.T) {
	for _, tc := range []struct {
		name        string
		permissions []string
		want        int
	}{
		{name: "admin key narrowed to members:view", permissions: []string{"members:view"}, want: http.StatusForbidden},
		{name: "admin key listing only settings:write", permissions: []string{"settings:write"}, want: http.StatusForbidden},
		{name: "admin key listing every admin permission", permissions: adminGrant(), want: http.StatusOK},
		{name: "unnarrowed admin key", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orgID := uuid.NewString()
			env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, tc.permissions))
			resp, err := http.Get(env.srv.URL + "/organizations/" + orgID + "/sso/connections")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close() //nolint:errcheck
			if resp.StatusCode != tc.want {
				t.Fatalf("GET sso connections = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestOrgKeyNeedsTheFullAdminGrantToCreateAnSSOConnection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		role        string
		permissions []string
		want        int
	}{
		{name: "admin key listing only settings:write", role: auth.RoleAdmin, permissions: []string{"settings:write"}, want: http.StatusForbidden},
		{name: "roleless key listing settings:write", permissions: []string{"settings:write"}, want: http.StatusForbidden},
		{name: "member key", role: auth.RoleMember, want: http.StatusForbidden},
		{name: "admin key listing every admin permission", role: auth.RoleAdmin, permissions: adminGrant(), want: http.StatusCreated},
		{name: "unnarrowed admin key", role: auth.RoleAdmin, want: http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orgID := uuid.NewString()
			env := newOrgKeyEnv(t, orgKeyCaller(orgID, tc.role, tc.permissions))
			res := doJSON(t, http.MethodPost, env.srv.URL+"/organizations/"+orgID+"/sso/connections",
				connBody(map[string]any{"default_role_on_jit": auth.RoleAdmin}))
			res.Body.Close() //nolint:errcheck
			if res.StatusCode != tc.want {
				t.Fatalf("POST sso connection = %d, want %d", res.StatusCode, tc.want)
			}
			if tc.want == http.StatusForbidden && env.connectionCount(t, orgID) != 0 {
				t.Fatal("a refused key created a connection anyway")
			}
		})
	}
}

func TestOrgKeyCannotHaveSSOSignInsAssignARoleWiderThanItsGrant(t *testing.T) {
	// billing_admin grants billing:update and billing:cancel, which the admin
	// role, and so a full admin key, does not hold.
	wider := auth.RoleBillingAdmin

	t.Run("create with a wider JIT role", func(t *testing.T) {
		orgID := uuid.NewString()
		env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		res := doJSON(t, http.MethodPost, env.srv.URL+"/organizations/"+orgID+"/sso/connections",
			connBody(map[string]any{"default_role_on_jit": wider}))
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden || env.connectionCount(t, orgID) != 0 {
			t.Fatalf("POST = %d with %d connections, want 403 and none", res.StatusCode, env.connectionCount(t, orgID))
		}
	})

	t.Run("create with a group mapped to a wider role", func(t *testing.T) {
		orgID := uuid.NewString()
		env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		body := connBody(map[string]any{"default_role_on_jit": auth.RoleMember})
		body["oidc"].(map[string]any)["claim_mappings"] = map[string]any{
			"email": "email", "groups": "groups", "group_to_role": map[string]string{"finance": wider},
		}
		res := doJSON(t, http.MethodPost, env.srv.URL+"/organizations/"+orgID+"/sso/connections", body)
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden || env.connectionCount(t, orgID) != 0 {
			t.Fatalf("POST = %d with %d connections, want 403 and none", res.StatusCode, env.connectionCount(t, orgID))
		}
	})

	t.Run("patch the JIT role wider", func(t *testing.T) {
		orgID := uuid.NewString()
		env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		cid := env.seedConnection(t, orgID, auth.RoleMember, nil)
		res := doJSON(t, http.MethodPatch, env.srv.URL+"/organizations/"+orgID+"/sso/connections/"+cid,
			map[string]any{"default_role_on_jit": wider})
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("PATCH = %d, want 403", res.StatusCode)
		}
		c, err := env.repo.GetSsoConnectionByID(context.Background(), cid)
		if err != nil {
			t.Fatal(err)
		}
		if c.DefaultRoleOnJit != auth.RoleMember {
			t.Fatalf("JIT role changed to %q", c.DefaultRoleOnJit)
		}
	})

	t.Run("patch a connection whose stored group map hands out a wider role", func(t *testing.T) {
		orgID := uuid.NewString()
		env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		cid := env.seedConnection(t, orgID, auth.RoleMember, map[string]string{"finance": wider})
		res := doJSON(t, http.MethodPatch, env.srv.URL+"/organizations/"+orgID+"/sso/connections/"+cid,
			map[string]any{"status": "active", "jit_provisioning_enabled": true})
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("PATCH = %d, want 403", res.StatusCode)
		}
	})

	t.Run("one-call federation with a wider JIT role", func(t *testing.T) {
		orgID := uuid.NewString()
		env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		res := doJSON(t, http.MethodPost, env.srv.URL+"/organizations/"+orgID+"/sso/federate", map[string]any{
			"discovery_url":       "https://idp.example/.well-known/openid-configuration",
			"admin_api_key":       "idp-admin-key",
			"default_role_on_jit": wider,
		})
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden || env.connectionCount(t, orgID) != 0 {
			t.Fatalf("POST federate = %d with %d connections, want 403 and none", res.StatusCode, env.connectionCount(t, orgID))
		}
	})

	t.Run("guided federation handshake with a wider JIT role", func(t *testing.T) {
		orgID := uuid.NewString()
		env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		q := url.Values{"org": {orgID}, "idp": {"https://idp.example"}, "default_role": {wider}}
		cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := cl.Get(env.srv.URL + "/sso/federate/start?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("GET federate/start = %d, want 403", res.StatusCode)
		}
	})

	t.Run("a role inside the grant still works", func(t *testing.T) {
		orgID := uuid.NewString()
		env := newOrgKeyEnv(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		body := connBody(map[string]any{"default_role_on_jit": auth.RoleAdmin})
		body["oidc"].(map[string]any)["claim_mappings"] = map[string]any{
			"email": "email", "groups": "groups", "group_to_role": map[string]string{"eng": auth.RoleMember},
		}
		res := doJSON(t, http.MethodPost, env.srv.URL+"/organizations/"+orgID+"/sso/connections", body)
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("POST = %d, want 201", res.StatusCode)
		}
	})
}

func TestOrgAdminPersonCanStillHaveSSOSignInsAssignBillingAdmin(t *testing.T) {
	srv, r, orgID := newOrgAdminEnv(t)
	res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+orgID+"/sso/connections",
		connBody(map[string]any{"default_role_on_jit": auth.RoleBillingAdmin}))
	res.Body.Close() //nolint:errcheck
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("POST = %d, want 201", res.StatusCode)
	}
	conns, err := r.ListSsoConnectionsByOrg(context.Background(), orgID)
	if err != nil || len(conns) != 1 {
		t.Fatalf("connections = %d (%v), want 1", len(conns), err)
	}
}

// tokenSigner stands in for the host's JWT signer: it hands out opaque tokens
// and returns the claims it signed for them.
type tokenSigner struct {
	mu     sync.Mutex
	claims map[string]map[string]any
}

func (s *tokenSigner) Sign(claims map[string]any) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claims == nil {
		s.claims = map[string]map[string]any{}
	}
	tok := uuid.NewString()
	s.claims[tok] = claims
	return tok, nil
}

func (s *tokenSigner) Verify(token string) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.claims[token]
	if !ok {
		return nil, errors.New("unknown token")
	}
	return c, nil
}

func (s *tokenSigner) Algo() string                { return "test" }
func (s *tokenSigner) KID() string                 { return "test" }
func (s *tokenSigner) PublicJWKS() ([]byte, error) { return nil, nil }

func TestOrgKeyHandshakeReturnRefusesAWiderJITRoleWithoutRedeemingTheGrant(t *testing.T) {
	var redeems atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/federate/redeem" {
			http.NotFound(w, r)
			return
		}
		redeems.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "idp-cid", "client_secret": "idp-secret"})
	}))
	t.Cleanup(idp.Close)

	orgID := uuid.NewString()
	p := newPlugin(t)
	r := memrepo.New()
	mux := http.NewServeMux()
	host := newFakeHost(r, "")
	signer := &tokenSigner{}
	host.signer = signer
	host.mw.AddResolver(&stubResolver{user: orgKeyCaller(orgID, auth.RoleAdmin, nil)})
	p.Routes(host, mux, humaapi.New(mux), "")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	host.base = srv.URL
	env := &orgKeyEnv{srv: srv, repo: r, p: p}

	returnLeg := func(defaultRole string) int {
		t.Helper()
		req, err := signer.Sign(map[string]any{"org_id": orgID, "idp_base": idp.URL, "default_role": defaultRole})
		if err != nil {
			t.Fatal(err)
		}
		cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := cl.Get(srv.URL + "/sso/federate/return?" + url.Values{"grant": {"g-" + defaultRole}, "req": {req}}.Encode())
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close() //nolint:errcheck
		return res.StatusCode
	}

	if status := returnLeg(auth.RoleBillingAdmin); status != http.StatusForbidden {
		t.Fatalf("return leg with a JIT role wider than the key = %d, want 403", status)
	}
	if n := redeems.Load(); n != 0 {
		t.Fatalf("a refused return leg redeemed the IdP grant %d time(s), leaving an IdP client yauth never stored", n)
	}
	if n := env.connectionCount(t, orgID); n != 0 {
		t.Fatalf("a refused return leg seeded %d connection(s)", n)
	}

	if status := returnLeg(auth.RoleMember); status != http.StatusFound {
		t.Fatalf("return leg with a JIT role inside the key's grant = %d, want 302", status)
	}
	if redeems.Load() != 1 || env.connectionCount(t, orgID) != 1 {
		t.Fatalf("accepted return leg: %d redeem(s), %d connection(s); want 1 and 1", redeems.Load(), env.connectionCount(t, orgID))
	}
}
