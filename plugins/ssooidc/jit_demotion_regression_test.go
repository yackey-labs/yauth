package ssooidc

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// TestJitUpsertDoesNotDemoteManuallyElevatedRole pins the JIT role rule: the
// IdP mapping may promote, but a later login must not rewrite an admin's
// manual promotion back down to the connection default.
func TestJitUpsertDoesNotDemoteManuallyElevatedRole(t *testing.T) {
	ctx := context.Background()
	r := memrepo.New()
	host := newFakeHost(r, "")
	p := &ssoOIDCPlugin{}
	now := time.Now().UTC()
	org, _ := r.CreateOrganization(ctx, domain.NewOrganization{ID: uuid.NewString(), Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now})
	u, _ := r.CreateUser(ctx, domain.NewUser{ID: uuid.NewString(), Email: "a@example.com", Role: "user", CreatedAt: now, UpdatedAt: now})
	if _, err := r.CreateMembership(ctx, domain.NewMembership{
		ID: uuid.NewString(), OrganizationID: org.ID, UserID: u.ID,
		Role: auth.RoleAdmin, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.upsertMembership(ctx, host, org.ID, u.ID, auth.RoleMember); err != nil {
		t.Fatal(err)
	}
	m, _ := r.GetMembershipByOrgUser(ctx, org.ID, u.ID)
	if m == nil || m.Role != auth.RoleAdmin {
		t.Fatalf("JIT demoted a manually promoted admin to %v", m.Role)
	}
}
