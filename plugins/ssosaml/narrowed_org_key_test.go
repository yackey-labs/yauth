package ssosaml

import (
	"context"
	"net/http"
	"net/http/httptest"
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

func newOrgKeyServer(t *testing.T, au *domain.AuthUser) (*httptest.Server, repo.Repository) {
	t.Helper()
	srv, r, _ := newOrgKeyServerWithPlugin(t, au)
	return srv, r
}

func newOrgKeyServerWithPlugin(t *testing.T, au *domain.AuthUser) (*httptest.Server, repo.Repository, *ssoSAMLPlugin) {
	t.Helper()
	r := memrepo.New()
	host := newFakeHost(r, "")
	host.mw.AddResolver(&stubResolver{user: au})
	mux := http.NewServeMux()
	p := newPlugin(t)
	p.Routes(host, mux, humaapi.New(mux), "")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	host.base = srv.URL
	return srv, r, p
}

func samlConnBody(t *testing.T, defaultRole string, groupToRole map[string]string) map[string]any {
	t.Helper()
	idp := newFakeIDP(t)
	return map[string]any{
		"name":                     "Okta",
		"status":                   "active",
		"jit_provisioning_enabled": true,
		"default_role_on_jit":      defaultRole,
		"saml": map[string]any{
			"idp_entity_id": idp.entityID,
			"idp_sso_url":   idp.srv.URL + "/sso",
			"idp_x509_cert": idp.certPEM,
			"attribute_mappings": map[string]any{
				"email":         "urn:oid:0.9.2342.19200300.100.1.3",
				"external_id":   DefaultExternalIDFromNameID,
				"group_to_role": groupToRole,
			},
		},
	}
}

func samlConnectionCount(t *testing.T, r repo.Repository, orgID string) int {
	t.Helper()
	conns, err := r.ListSsoConnectionsByOrg(context.Background(), orgID)
	if err != nil {
		t.Fatal(err)
	}
	return len(conns)
}

func TestSAMLConnectionAdminHonoursAnOrgKeysPermissionList(t *testing.T) {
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
			srv, _ := newOrgKeyServer(t, orgKeyCaller(orgID, auth.RoleAdmin, tc.permissions))
			res := doJSON(t, http.MethodGet, srv.URL+"/organizations/"+orgID+"/sso/saml/connections", nil)
			res.Body.Close() //nolint:errcheck
			if res.StatusCode != tc.want {
				t.Fatalf("GET saml connections = %d, want %d", res.StatusCode, tc.want)
			}
		})
	}
}

func TestOrgKeyNeedsTheFullAdminGrantToCreateASAMLConnection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		role        string
		permissions []string
		want        int
	}{
		{name: "admin key listing only settings:write", role: auth.RoleAdmin, permissions: []string{"settings:write"}, want: http.StatusForbidden},
		{name: "roleless key listing settings:write", permissions: []string{"settings:write"}, want: http.StatusForbidden},
		{name: "admin key listing every admin permission", role: auth.RoleAdmin, permissions: adminGrant(), want: http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orgID := uuid.NewString()
			srv, r := newOrgKeyServer(t, orgKeyCaller(orgID, tc.role, tc.permissions))
			res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+orgID+"/sso/saml/connections",
				samlConnBody(t, auth.RoleAdmin, nil))
			res.Body.Close() //nolint:errcheck
			if res.StatusCode != tc.want {
				t.Fatalf("POST saml connection = %d, want %d", res.StatusCode, tc.want)
			}
			if tc.want == http.StatusForbidden && samlConnectionCount(t, r, orgID) != 0 {
				t.Fatal("a refused key created a connection anyway")
			}
		})
	}
}

func TestOrgKeyCannotHaveSAMLSignInsAssignARoleWiderThanItsGrant(t *testing.T) {
	// billing_admin grants billing:update and billing:cancel, which a full
	// admin key does not hold.
	wider := auth.RoleBillingAdmin
	for _, tc := range []struct {
		name        string
		defaultRole string
		groupToRole map[string]string
		want        int
	}{
		{name: "wider JIT role", defaultRole: wider, want: http.StatusForbidden},
		{name: "group mapped to a wider role", defaultRole: auth.RoleMember, groupToRole: map[string]string{"finance": wider}, want: http.StatusForbidden},
		{name: "roles inside the grant", defaultRole: auth.RoleAdmin, groupToRole: map[string]string{"eng": auth.RoleMember}, want: http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orgID := uuid.NewString()
			srv, r := newOrgKeyServer(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
			res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+orgID+"/sso/saml/connections",
				samlConnBody(t, tc.defaultRole, tc.groupToRole))
			res.Body.Close() //nolint:errcheck
			if res.StatusCode != tc.want {
				t.Fatalf("POST = %d, want %d", res.StatusCode, tc.want)
			}
			if tc.want == http.StatusForbidden && samlConnectionCount(t, r, orgID) != 0 {
				t.Fatal("a refused key created a connection anyway")
			}
		})
	}

	t.Run("patch the JIT role wider", func(t *testing.T) {
		orgID := uuid.NewString()
		srv, r := newOrgKeyServer(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+orgID+"/sso/saml/connections",
			samlConnBody(t, auth.RoleMember, nil))
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("seed POST = %d, want 201", res.StatusCode)
		}
		conns, err := r.ListSsoConnectionsByOrg(context.Background(), orgID)
		if err != nil || len(conns) != 1 {
			t.Fatalf("connections = %d (%v)", len(conns), err)
		}
		res = doJSON(t, http.MethodPatch, srv.URL+"/organizations/"+orgID+"/sso/saml/connections/"+conns[0].ID,
			map[string]any{"default_role_on_jit": wider})
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("PATCH = %d, want 403", res.StatusCode)
		}
		c, err := r.GetSsoConnectionByID(context.Background(), conns[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if c.DefaultRoleOnJit != auth.RoleMember {
			t.Fatalf("JIT role changed to %q", c.DefaultRoleOnJit)
		}
	})

	t.Run("patch a connection whose stored group map already hands out a wider role", func(t *testing.T) {
		orgID := uuid.NewString()
		srv, r, p := newOrgKeyServerWithPlugin(t, orgKeyCaller(orgID, auth.RoleAdmin, nil))
		idp := newFakeIDP(t)
		raw, err := marshalSamlConfig(p.cfg.EncryptionKey, SamlConnectionConfig{
			IdpEntityID: idp.entityID, IdpSsoURL: idp.srv.URL + "/sso", IdpX509Cert: idp.certPEM,
			AttributeMappings: AttributeMappings{GroupToRole: map[string]string{"finance": wider}},
		})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		c, err := r.CreateSsoConnection(context.Background(), domain.NewSsoConnection{
			ID: uuid.NewString(), OrganizationID: orgID, Kind: domain.ConnectionKindSamlSP,
			Name: "Okta", Status: domain.ConnectionStatusActive, Config: raw,
			JitProvisioningEnabled: true, DefaultRoleOnJit: auth.RoleMember, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		res := doJSON(t, http.MethodPatch, srv.URL+"/organizations/"+orgID+"/sso/saml/connections/"+c.ID,
			map[string]any{"name": "Renamed"})
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("PATCH leaving a stored wider group map in place = %d, want 403", res.StatusCode)
		}

		res = doJSON(t, http.MethodPatch, srv.URL+"/organizations/"+orgID+"/sso/saml/connections/"+c.ID,
			map[string]any{"saml": map[string]any{"attribute_mappings": map[string]any{"group_to_role": map[string]string{"finance": auth.RoleMember}}}})
		res.Body.Close() //nolint:errcheck
		if res.StatusCode != http.StatusOK {
			t.Fatalf("PATCH replacing the group map with roles inside the grant = %d, want 200", res.StatusCode)
		}
	})
}
