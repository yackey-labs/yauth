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

// TestJitUpsertAppliesIdPDemotion pins the directory rule: leaving an IdP
// group removes the org role on the next login (owners are the exception and
// are protected by the repository).
func TestJitUpsertAppliesIdPDemotion(t *testing.T) {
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
	if m == nil || m.Role != auth.RoleMember {
		t.Fatalf("IdP group removal left role %v, want member", m.Role)
	}
}
