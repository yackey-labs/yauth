package conformance

import (
	"slices"
	"testing"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
)

// A group grants app access, a groups claim and group-derived app roles only
// while the user's membership in the group's org is active. A user with no
// membership row in that org keeps the grant, so installs that manage groups
// without memberships are unaffected.
var groupMembershipStatusCases = []testCase{
	{"non_active_org_membership_grants_nothing_from_that_orgs_groups", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateOrgForCascade(t, r, "o_kept", "Kept", "kept")
		mustCreateOrgForCascade(t, r, "o_paused", "Paused", "paused")
		mustJoin(t, r, "m_kept", "o_kept", "u1")
		paused := mustJoin(t, r, "m_paused", "o_paused", "u1")
		mustCreateGroupForCascade(t, r, "g_kept", "o_kept", "engineering")
		mustCreateGroupForCascade(t, r, "g_paused", "o_paused", "finance")
		mustGrantGroupAccess(t, r, "g_kept", "u1", "client_kept", "cra_kept", "dev")
		mustGrantGroupAccess(t, r, "g_paused", "u1", "client_paused", "cra_paused", "approver")

		for _, status := range []domain.MembershipStatus{domain.MembershipSuspended, domain.MembershipInvited} {
			setMembershipStatus(t, r, paused, status)

			assertGroupAccess(t, r, "client_paused", "u1", false)
			assertGroupAccess(t, r, "client_kept", "u1", true)
			assertGroupNames(t, r, "u1", []string{"engineering"})
			assertClientRoles(t, r, "client_paused", "u1", nil)
			assertClientRoles(t, r, "client_kept", "u1", []string{"dev"})
		}

		setMembershipStatus(t, r, paused, domain.MembershipActive)
		assertGroupAccess(t, r, "client_paused", "u1", true)
		assertGroupNames(t, r, "u1", []string{"engineering", "finance"})
		assertClientRoles(t, r, "client_paused", "u1", []string{"approver"})
	}},
	{"group_without_org_membership_still_grants", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateOrgForCascade(t, r, "o1", "Acme", "acme")
		mustCreateGroupForCascade(t, r, "g1", "o1", "engineering")
		mustGrantGroupAccess(t, r, "g1", "u1", "client_gated", "cra1", "dev")

		assertGroupAccess(t, r, "client_gated", "u1", true)
		assertGroupNames(t, r, "u1", []string{"engineering"})
		assertClientRoles(t, r, "client_gated", "u1", []string{"dev"})
	}},
	{"direct_client_role_ignores_membership_status", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateOrgForCascade(t, r, "o1", "Acme", "acme")
		m := mustJoin(t, r, "m1", "o1", "u1")
		setMembershipStatus(t, r, m, domain.MembershipSuspended)
		u1 := "u1"
		if err := r.AssignClientRole(ctx(), domain.NewClientRoleAssignment{
			ID: "cra1", ClientID: "cli", Role: "viewer", UserID: &u1, CreatedAt: nowUTC(),
		}); err != nil {
			t.Fatalf("AssignClientRole: %v", err)
		}
		assertClientRoles(t, r, "cli", "u1", []string{"viewer"})
	}},
}

func mustJoin(t *testing.T, r repo.Repository, id, orgID, userID string) string {
	t.Helper()
	now := nowUTC()
	if _, err := r.CreateMembership(ctx(), domain.NewMembership{
		ID: id, OrganizationID: orgID, UserID: userID,
		Role: "member", Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateMembership(%s): %v", id, err)
	}
	return id
}

func setMembershipStatus(t *testing.T, r repo.Repository, membershipID string, status domain.MembershipStatus) {
	t.Helper()
	now := nowUTC()
	if _, err := r.UpdateMembership(ctx(), membershipID, domain.UpdateMembership{
		Status: &status, UpdatedAt: &now,
	}); err != nil {
		t.Fatalf("UpdateMembership(%s, %s): %v", membershipID, status, err)
	}
}

func assertGroupAccess(t *testing.T, r repo.Repository, clientID, userID string, want bool) {
	t.Helper()
	got, err := r.UserInAssignedGroup(ctx(), clientID, userID)
	if err != nil {
		t.Fatalf("UserInAssignedGroup(%s): %v", clientID, err)
	}
	if got != want {
		t.Errorf("UserInAssignedGroup(%s, %s) = %v, want %v", clientID, userID, got, want)
	}
}

func assertGroupNames(t *testing.T, r repo.Repository, userID string, want []string) {
	t.Helper()
	got, err := r.ListGroupNamesForUser(ctx(), userID)
	if err != nil {
		t.Fatalf("ListGroupNamesForUser: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("ListGroupNamesForUser(%s) = %v, want %v", userID, got, want)
	}
}

func assertClientRoles(t *testing.T, r repo.Repository, clientID, userID string, want []string) {
	t.Helper()
	got, err := r.ResolveUserRolesForClient(ctx(), clientID, userID)
	if err != nil {
		t.Fatalf("ResolveUserRolesForClient(%s): %v", clientID, err)
	}
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !slices.Equal(got, want) {
		t.Errorf("ResolveUserRolesForClient(%s, %s) = %v, want %v", clientID, userID, got, want)
	}
}
