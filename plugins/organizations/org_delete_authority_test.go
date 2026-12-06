package organizations

import (
	"net/http"
	"testing"

	"github.com/yackey-labs/yauth/auth"
)

func deleteOrg(t *testing.T, baseURL, orgID string) int {
	t.Helper()
	res := doJSON(t, http.MethodDelete, baseURL+"/organizations/"+orgID, nil)
	res.Body.Close()
	return res.StatusCode
}

func requireOrgStillExists(t *testing.T, f orgFixture) {
	t.Helper()
	o, err := f.repo.GetOrganizationByID(t.Context(), f.orgID)
	if err != nil || o == nil {
		t.Fatalf("organization was deleted (err=%v)", err)
	}
}

func TestOnlyTheOwnerCanDeleteTheOrganization(t *testing.T) {
	f := seedOrgFixture(t)
	admin := seedIDORUser(t, f.repo, "admin@acme.test")
	seedMember(t, f.repo, f.orgID, admin.ID, auth.RoleAdmin)

	if got := deleteOrg(t, newServerFor(t, admin, f.repo).URL, f.orgID); got != http.StatusForbidden {
		t.Fatalf("org admin DELETE = %d, want 403", got)
	}
	requireOrgStillExists(t, f)

	if got := deleteOrg(t, newServerFor(t, f.owner, f.repo).URL, f.orgID); got != http.StatusNoContent {
		t.Fatalf("owner DELETE = %d, want 204", got)
	}
}

func TestNoOrgAPIKeyCanDeleteTheOrganization(t *testing.T) {
	for _, tc := range []struct {
		name        string
		role        string
		permissions []string
	}{
		{name: "unnarrowed admin key", role: auth.RoleAdmin},
		{name: "narrowed admin key", role: auth.RoleAdmin, permissions: []string{"members:view"}},
		{name: "roleless key listing org:delete", permissions: []string{"org:delete"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := seedOrgFixture(t)
			srv := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, tc.role, tc.permissions), f.repo)
			if got := deleteOrg(t, srv.URL, f.orgID); got != http.StatusForbidden {
				t.Fatalf("%s DELETE = %d, want 403", tc.name, got)
			}
			requireOrgStillExists(t, f)
		})
	}
}
