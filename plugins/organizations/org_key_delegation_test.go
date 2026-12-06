// An org API key may only hand on authority it holds itself: a role it
// assigns, a key it mints or rotates, an application scope it passes on.
// People keep the authority their role gives them.
package organizations

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
)

func callStatus(t *testing.T, method, url string, body any) (int, string) {
	t.Helper()
	res := doJSON(t, method, url, body)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// enrollableUser verifies the fixture's domain and returns a user whose
// address it covers, so direct enrolment is allowed and only the caller's
// authority decides the answer.
func enrollableUser(t *testing.T, f orgFixture) domain.User {
	t.Helper()
	d, err := f.repo.GetOrganizationDomainByID(t.Context(), f.domainID)
	if err != nil {
		t.Fatalf("load fixture domain: %v", err)
	}
	now := time.Now().UTC()
	if _, err := f.repo.SetOrganizationDomainVerification(t.Context(), d.ID, domain.DomainVerified, &now, now); err != nil {
		t.Fatalf("verify fixture domain: %v", err)
	}
	return seedIDORUser(t, f.repo, "new-"+uuid.NewString()[:8]+"@"+d.Domain)
}

func TestNarrowedOrgKeyCannotAssignARoleWiderThanItsOwnGrant(t *testing.T) {
	f := seedOrgFixture(t)
	base := "/organizations/" + f.orgID

	inviter := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:invite"}), f.repo)
	if status, body := callStatus(t, http.MethodPost, inviter.URL+base+"/invitations",
		map[string]any{"email": "accomplice@elsewhere.test", "role": auth.RoleAdmin}); status != http.StatusForbidden {
		t.Errorf("members:invite key inviting an admin = %d, want 403; body=%s", status, body)
	}

	target := enrollableUser(t, f)
	if status, body := callStatus(t, http.MethodPost, inviter.URL+base+"/members",
		map[string]any{"user_id": target.ID, "role": auth.RoleAdmin}); status != http.StatusForbidden {
		t.Errorf("members:invite key enrolling an admin = %d, want 403; body=%s", status, body)
	}
	if m, _ := f.repo.GetMembershipByOrgUser(t.Context(), f.orgID, target.ID); m != nil {
		t.Errorf("refused enrolment still wrote a membership: %+v", m)
	}

	changer := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:change_role"}), f.repo)
	if status, body := callStatus(t, http.MethodPost, changer.URL+base+"/members/"+f.member.ID+"/role",
		map[string]any{"role": auth.RoleAdmin}); status != http.StatusForbidden {
		t.Errorf("members:change_role key promoting to admin = %d, want 403; body=%s", status, body)
	}
	if m, _ := f.repo.GetMembershipByOrgUser(t.Context(), f.orgID, f.member.ID); m == nil || m.Role != auth.RoleMember {
		t.Errorf("member's role after a refused promotion = %+v, want member", m)
	}

	settings := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"settings:write"}), f.repo)
	if status, body := callStatus(t, http.MethodPost, settings.URL+base+"/domains",
		map[string]any{"domain": "auto-" + uuid.NewString()[:8] + ".test", "auto_join_on_signup": true, "default_role_on_auto_join": auth.RoleAdmin}); status != http.StatusForbidden {
		t.Errorf("settings:write key claiming a domain that auto-joins as admin = %d, want 403; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPatch, settings.URL+base+"/domains/"+f.domainID,
		map[string]any{"auto_join_on_signup": true, "default_role_on_auto_join": auth.RoleAdmin}); status != http.StatusForbidden {
		t.Errorf("settings:write key making a domain auto-join as admin = %d, want 403; body=%s", status, body)
	}
}

func TestNarrowedOrgKeyCanAssignARoleInsideItsOwnGrant(t *testing.T) {
	f := seedOrgFixture(t)
	base := "/organizations/" + f.orgID
	key := newTestServerWithSharedRepoAndPrincipal(t,
		orgKeyCaller(f, auth.RoleAdmin, []string{"members:invite", "members:change_role", "members:view", "settings:read", "settings:write"}), f.repo)

	if status, body := callStatus(t, http.MethodPost, key.URL+base+"/invitations",
		map[string]any{"email": "colleague@elsewhere.test", "role": auth.RoleViewer}); status != http.StatusCreated {
		t.Errorf("inviting a viewer = %d, want 201; body=%s", status, body)
	}
	target := enrollableUser(t, f)
	if status, body := callStatus(t, http.MethodPost, key.URL+base+"/members",
		map[string]any{"user_id": target.ID, "role": auth.RoleMember}); status != http.StatusCreated {
		t.Errorf("enrolling a member = %d, want 201; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPost, key.URL+base+"/members/"+f.member.ID+"/role",
		map[string]any{"role": auth.RoleViewer}); status != http.StatusOK {
		t.Errorf("changing a member to viewer = %d, want 200; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPatch, key.URL+base+"/domains/"+f.domainID,
		map[string]any{"auto_join_on_signup": true}); status != http.StatusOK {
		t.Errorf("turning on auto-join as member = %d, want 200; body=%s", status, body)
	}
}

func TestOrgAdminPersonCanStillAssignRolesTheAdminRoleDoesNotHold(t *testing.T) {
	f := seedOrgFixture(t)
	admin := seedIDORUser(t, f.repo, "admin-"+uuid.NewString()[:8]+"@acme.test")
	seedMember(t, f.repo, f.orgID, admin.ID, auth.RoleAdmin)
	srv := newServerFor(t, admin, f.repo)
	base := "/organizations/" + f.orgID

	if status, body := callStatus(t, http.MethodPost, srv.URL+base+"/invitations",
		map[string]any{"email": "finance@elsewhere.test", "role": auth.RoleBillingAdmin}); status != http.StatusCreated {
		t.Errorf("admin inviting a billing_admin = %d, want 201; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPost, srv.URL+base+"/members/"+f.member.ID+"/role",
		map[string]any{"role": auth.RoleBillingAdmin}); status != http.StatusOK {
		t.Errorf("admin making a member billing_admin = %d, want 200; body=%s", status, body)
	}
}

func TestOrgAdminPersonCanRevokeAKeyHoldingPermissionsTheAdminRoleLacks(t *testing.T) {
	f := seedOrgFixture(t)
	admin := seedIDORUser(t, f.repo, "admin-"+uuid.NewString()[:8]+"@acme.test")
	seedMember(t, f.repo, f.orgID, admin.ID, auth.RoleAdmin)
	billingKey := seedOrgKey(t, f.repo, f.orgID, f.owner.ID, "", []string{"billing:update"})
	srv := newServerFor(t, admin, f.repo)

	status, body := callStatus(t, http.MethodPost, srv.URL+"/organizations/"+f.orgID+"/api-keys/"+billingKey+"/rotate", nil)
	if status != http.StatusForbidden {
		t.Fatalf("admin rotating (and receiving the secret of) a billing:update key = %d, want 403; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodDelete, srv.URL+"/organizations/"+f.orgID+"/api-keys/"+billingKey, nil); status != http.StatusNoContent {
		t.Fatalf("admin revoking a key minted by the owner = %d, want 204; body=%s", status, body)
	}
}

func TestOrgAdminPersonCannotMintAKeyWithARoleHoldingPermissionsTheAdminRoleLacks(t *testing.T) {
	f := seedOrgFixture(t)
	admin := seedIDORUser(t, f.repo, "admin-"+uuid.NewString()[:8]+"@acme.test")
	seedMember(t, f.repo, f.orgID, admin.ID, auth.RoleAdmin)
	base := "/organizations/" + f.orgID + "/api-keys"

	srv := newServerFor(t, admin, f.repo)
	if status, body := callStatus(t, http.MethodPost, srv.URL+base,
		map[string]any{"name": "finance", "role": auth.RoleBillingAdmin}); status != http.StatusForbidden {
		t.Errorf("admin minting a billing_admin key = %d, want 403; body=%s", status, body)
	}

	owner := newServerFor(t, f.owner, f.repo)
	if status, body := callStatus(t, http.MethodPost, owner.URL+base,
		map[string]any{"name": "finance", "role": auth.RoleBillingAdmin}); status != http.StatusCreated {
		t.Errorf("owner minting a billing_admin key = %d, want 201; body=%s", status, body)
	}
}

func TestOrgKeyCannotHandOnAnApplicationScopeItDoesNotHold(t *testing.T) {
	f := seedOrgFixture(t)
	base := "/organizations/" + f.orgID
	narrowed := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"settings:write"}), f.repo)

	if status, body := callStatus(t, http.MethodPost, narrowed.URL+base+"/api-keys",
		map[string]any{"name": "refunder", "permissions": []string{"settings:write", "app:refund"}}); status != http.StatusForbidden {
		t.Errorf("minting app:refund from a key without it = %d, want 403; body=%s", status, body)
	}

	refundKey := seedOrgKey(t, f.repo, f.orgID, f.owner.ID, "", []string{"settings:write", "app:refund"})
	status, body := callStatus(t, http.MethodPost, narrowed.URL+base+"/api-keys/"+refundKey+"/rotate", nil)
	if status != http.StatusForbidden {
		t.Errorf("rotating a key holding app:refund from a key without it = %d, want 403; body=%s", status, body)
	}
	var leaked struct {
		Secret string `json:"secret"`
	}
	if json.Unmarshal([]byte(body), &leaked) == nil && leaked.Secret != "" {
		t.Error("rotation handed out the secret of a key holding a scope the caller lacks")
	}

	holder := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"settings:write", "app:refund"}), f.repo)
	if status, body := callStatus(t, http.MethodPost, holder.URL+base+"/api-keys",
		map[string]any{"name": "refunder", "permissions": []string{"app:refund"}}); status != http.StatusCreated {
		t.Errorf("minting app:refund from a key that holds it = %d, want 201; body=%s", status, body)
	}

	owner := newServerFor(t, f.owner, f.repo)
	if status, body := callStatus(t, http.MethodPost, owner.URL+base+"/api-keys",
		map[string]any{"name": "refunder", "permissions": []string{"app:refund"}}); status != http.StatusCreated {
		t.Errorf("owner minting an application scope = %d, want 201; body=%s", status, body)
	}
}

func TestOrgKeyWithoutAPermissionListKeepsItsReads(t *testing.T) {
	f := seedOrgFixture(t)
	for _, role := range []string{"deployer", ""} {
		srv := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, role, nil), f.repo)
		for _, path := range []string{"/members", "/groups", "/groups/" + f.groupID, "/groups/" + f.groupID + "/members", "/policy"} {
			status, body := callStatus(t, http.MethodGet, srv.URL+"/organizations/"+f.orgID+path, nil)
			if status == http.StatusForbidden || status == http.StatusUnauthorized || status >= 500 {
				t.Errorf("key with role %q and no list GET %s = %d, want it read as before; body=%s", role, path, status, body)
			}
		}
	}
}

func TestNarrowedOrgKeyCannotAssignACustomRole(t *testing.T) {
	f := seedOrgFixture(t)
	base := "/organizations/" + f.orgID

	narrowed := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:invite", "members:change_role"}), f.repo)
	if status, body := callStatus(t, http.MethodPost, narrowed.URL+base+"/invitations",
		map[string]any{"email": "auditor@elsewhere.test", "role": "auditor"}); status != http.StatusForbidden {
		t.Errorf("narrowed key inviting a custom role = %d, want 403; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPost, narrowed.URL+base+"/members/"+f.member.ID+"/role",
		map[string]any{"role": "auditor"}); status != http.StatusForbidden {
		t.Errorf("narrowed key giving a member a custom role = %d, want 403; body=%s", status, body)
	}

	full := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, nil), f.repo)
	if status, body := callStatus(t, http.MethodPost, full.URL+base+"/invitations",
		map[string]any{"email": "auditor@elsewhere.test", "role": "auditor"}); status != http.StatusCreated {
		t.Errorf("unnarrowed admin key inviting a custom role = %d, want 201; body=%s", status, body)
	}
}

func TestOrgKeyNeedsMembersInviteToLetPeopleJoinThroughADomain(t *testing.T) {
	f := seedOrgFixture(t)
	base := "/organizations/" + f.orgID
	settingsOnly := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:view", "settings:read", "settings:write"}), f.repo)

	if status, body := callStatus(t, http.MethodPost, settingsOnly.URL+base+"/domains",
		map[string]any{"domain": "auto-" + uuid.NewString()[:8] + ".test", "auto_join_on_signup": true, "default_role_on_auto_join": auth.RoleViewer}); status != http.StatusForbidden {
		t.Errorf("settings-only key claiming an auto-join domain = %d, want 403; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPatch, settingsOnly.URL+base+"/domains/"+f.domainID,
		map[string]any{"auto_join_on_signup": true}); status != http.StatusForbidden {
		t.Errorf("settings-only key turning on auto-join = %d, want 403; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPatch, settingsOnly.URL+base+"/domains/"+f.domainID,
		map[string]any{"require_email_verified": false}); status != http.StatusOK {
		t.Errorf("settings-only key editing a domain without auto-join = %d, want 200; body=%s", status, body)
	}

	on, adminRole := true, auth.RoleAdmin
	if _, err := f.repo.UpdateOrganizationDomain(t.Context(), f.domainID, domain.UpdateOrganizationDomain{
		AutoJoinOnSignup: &on, DefaultRoleOnAutoJoin: &adminRole, RequireEmailVerified: &on,
	}); err != nil {
		t.Fatal(err)
	}
	if status, body := callStatus(t, http.MethodPost, settingsOnly.URL+base+"/domains/"+f.domainID+"/verify", nil); status != http.StatusForbidden {
		t.Errorf("settings-only key verifying a claim that auto-joins as admin = %d, want 403; body=%s", status, body)
	}
	if d, err := f.repo.GetOrganizationDomainByID(t.Context(), f.domainID); err != nil || d.Status != domain.DomainPending {
		t.Errorf("claim after a refused verify = %+v (%v), want still pending", d, err)
	}

	inviter := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:invite", "settings:read", "settings:write"}), f.repo)
	if status, body := callStatus(t, http.MethodPatch, inviter.URL+base+"/domains/"+f.domainID,
		map[string]any{"require_email_verified": false}); status != http.StatusForbidden {
		t.Errorf("key loosening sign-up checks on a domain that auto-joins as admin = %d, want 403; body=%s", status, body)
	}
	if d, err := f.repo.GetOrganizationDomainByID(t.Context(), f.domainID); err != nil || !d.RequireEmailVerified {
		t.Errorf("require_email_verified after a refused PATCH = %+v (%v), want true", d, err)
	}
}

func TestNarrowedOrgKeyCannotMintOrRotateAKeyWithACustomRole(t *testing.T) {
	f := seedOrgFixture(t)
	base := "/organizations/" + f.orgID + "/api-keys"
	customRoleKey := seedOrgKey(t, f.repo, f.orgID, f.owner.ID, "app_superadmin", nil)

	narrowed := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"settings:write"}), f.repo)
	if status, body := callStatus(t, http.MethodPost, narrowed.URL+base,
		map[string]any{"name": "escalate", "role": "app_superadmin"}); status != http.StatusForbidden {
		t.Errorf("narrowed key minting a custom-role key = %d, want 403; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPost, narrowed.URL+base+"/"+customRoleKey+"/rotate", nil); status != http.StatusForbidden {
		t.Errorf("narrowed key rotating a custom-role key = %d, want 403; body=%s", status, body)
	}

	full := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, nil), f.repo)
	if status, body := callStatus(t, http.MethodPost, full.URL+base,
		map[string]any{"name": "custom", "role": "app_superadmin"}); status != http.StatusCreated {
		t.Errorf("unnarrowed admin key minting a custom-role key = %d, want 201; body=%s", status, body)
	}
	if status, body := callStatus(t, http.MethodPost, full.URL+base+"/"+customRoleKey+"/rotate", nil); status != http.StatusOK && status != http.StatusCreated {
		t.Errorf("unnarrowed admin key rotating a custom-role key = %d, want success; body=%s", status, body)
	}
}
