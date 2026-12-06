package ssooidc

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
)

func orgKeyCaller(orgID string, permissions []string) *domain.AuthUser {
	creator := uuid.NewString()
	p := domain.NewServiceAccountPrincipal(orgID, uuid.NewString(), creator)
	role := auth.RoleAdmin
	p.Role = &role
	p.Scopes = permissions
	return &domain.AuthUser{User: domain.User{ID: creator}, Method: domain.AuthMethodServiceAccount, Principal: p}
}

func TestSSOConnectionAdminHonoursAnOrgKeysPermissionList(t *testing.T) {
	for _, tc := range []struct {
		name        string
		permissions []string
		want        int
	}{
		{name: "admin key narrowed to members:view", permissions: []string{"members:view"}, want: http.StatusForbidden},
		{name: "admin key listing settings:write", permissions: []string{"settings:write"}, want: http.StatusOK},
		{name: "unnarrowed admin key", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orgID := uuid.NewString()
			env := newFederateEnv(t, orgKeyCaller(orgID, tc.permissions))
			resp, err := env.client.Get(env.srv.URL + "/organizations/" + orgID + "/sso/connections")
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
