package auth

import (
	"testing"

	"github.com/yackey-labs/yauth/domain"
)

// KeySatisfiesRole is the narrowest signature-compatible narrowing of a
// role gate for callers that CAN see the key's scope list.
func TestKeySatisfiesRole(t *testing.T) {
	cases := []struct {
		name     string
		role     string
		scopes   []string
		required string
		want     bool
	}{
		{"role-only admin passes admin gate (matches RequireOrgRole)", RoleAdmin, nil, RoleAdmin, true},
		{"role-only viewer fails admin gate", RoleViewer, nil, RoleAdmin, false},
		{"empty scope list means role-only", RoleAdmin, []string{}, RoleAdmin, true},
		{"blank scope list means role-only", RoleAdmin, []string{"  "}, RoleAdmin, true},
		{"narrowed admin fails admin gate (the pinned gap)", RoleAdmin, []string{"members:view"}, RoleAdmin, false},
		{"narrowed admin fails even member gate (loses full member set)", RoleAdmin, []string{"members:view"}, RoleMember, false},
		{"fully-scoped admin passes admin gate", RoleAdmin, []string{"members:view", "members:invite", "members:remove", "members:change_role", "billing:view", "settings:read", "settings:write"}, RoleAdmin, true},
		{"custom role never passes built-in gate", "support_bot", []string{"members:view"}, RoleMember, false},
		{"unknown required role denies", RoleAdmin, nil, "telepathy", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := KeySatisfiesRole(tc.role, tc.scopes, tc.required); got != tc.want {
				t.Fatalf("KeySatisfiesRole(%q,%q,%q) = %v, want %v",
					tc.role, tc.scopes, tc.required, got, tc.want)
			}
		})
	}
}

// RoleAtLeast compares roles only, so it passes a scoped-down key; the
// scope-aware helpers refuse it. Gates that may see a service account must
// use the latter (middleware.RequireOrgRole does).
func TestRoleGateDivergencePinned(t *testing.T) {
	role, scopes := RoleAdmin, []string{"members:view"}
	if !RoleAtLeast(role, RoleAdmin) {
		t.Fatalf("precondition: RoleAtLeast(admin, admin) must be true (role gate passes)")
	}
	if KeySatisfiesRole(role, scopes, RoleAdmin) {
		t.Fatalf("KeySatisfiesRole(admin, [members:view], admin) must be false (narrowed key fails)")
	}
	if KeyHasPermission(role, scopes, PermMembersInvite) {
		t.Fatalf("KeyHasPermission must refuse members:invite for the narrowed key")
	}
	if !KeyHasPermission(role, scopes, PermMembersView) {
		t.Fatalf("KeyHasPermission must still grant members:view")
	}
}

// Pins the user-scoped behaviour: an explicit scope list resolves to a
// NARROWED first-party principal (not Delegated), so HasScope enforces the
// list while sensitive-route guards still treat the key as the user's own.
func TestUserScopedScopesUseANarrowedPrincipal(t *testing.T) {
	p := domain.NewNarrowedUserPrincipal("u1", []string{"read:users"})
	if !p.Narrowed || p.IsDelegated() {
		t.Fatalf("scoped user principal = %+v, want Narrowed and not Delegated", p)
	}
	if !p.HasScope("read:users") || p.HasScope("write") {
		t.Fatalf("HasScope does not honour the narrowed list: %v", p.Scope)
	}
	if p.IsServiceAccount() {
		t.Fatalf("user principal must not read as a service account")
	}
	// EffectiveKeyPermissions is org-scoped only: with no role and no
	// scopes it grants nothing, so it cannot serve as a user-key gate.
	if got := EffectiveKeyPermissions("", nil); len(got) != 0 {
		t.Fatalf("roleless/scopeless grant must be empty, got %v", got.List())
	}
}

func TestPermissionMissingForRole(t *testing.T) {
	admin := DefaultPermissions(RoleAdmin)
	for _, tc := range []struct {
		name   string
		grants PermissionSet
		role   string
		want   Permission
	}{
		{name: "admin grant covers member", grants: admin, role: RoleMember},
		{name: "admin grant lacks billing_admin's billing:cancel", grants: admin, role: RoleBillingAdmin, want: PermBillingCancel},
		{name: "invite-only grant lacks admin", grants: NewPermissionSet(PermMembersInvite), role: RoleAdmin, want: PermBillingView},
		{name: "admin grant covers a custom role", grants: admin, role: "auditor"},
		{name: "narrowed grant cannot cover a custom role", grants: NewPermissionSet(PermMembersInvite, PermMembersView), role: "auditor", want: PermBillingView},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PermissionMissingForRole(tc.grants, tc.role); got != tc.want {
				t.Fatalf("PermissionMissingForRole = %q, want %q", got, tc.want)
			}
		})
	}
}
