package ssosaml

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/humaapi"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

func TestSAMLConnectionAdminHonoursAnOrgKeysPermissionList(t *testing.T) {
	for _, tc := range []struct {
		name        string
		permissions []string
		want        int
	}{
		{name: "admin key narrowed to members:view", permissions: []string{"members:view"}, want: http.StatusForbidden},
		{name: "unnarrowed admin key", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orgID := uuid.NewString()
			creator := uuid.NewString()
			p := domain.NewServiceAccountPrincipal(orgID, uuid.NewString(), creator)
			role := auth.RoleAdmin
			p.Role = &role
			p.Scopes = tc.permissions
			au := &domain.AuthUser{User: domain.User{ID: creator}, Method: domain.AuthMethodServiceAccount, Principal: p}

			host := newFakeHost(memrepo.New(), "")
			host.mw.AddResolver(&stubResolver{user: au})
			mux := http.NewServeMux()
			newPlugin(t).Routes(host, mux, humaapi.New(mux), "")
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)

			res := doJSON(t, http.MethodGet, srv.URL+"/organizations/"+orgID+"/sso/saml/connections", nil)
			res.Body.Close() //nolint:errcheck
			if res.StatusCode != tc.want {
				t.Fatalf("GET saml connections = %d, want %d", res.StatusCode, tc.want)
			}
		})
	}
}
