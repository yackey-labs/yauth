package ssosaml

// Whoever registered an address before its owner proved it could have founded
// or joined an org and wired its connection to an IdP of their own. Once the
// owner claims the account, that membership must not let the connection back
// in.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
)

func claimByTakeover(t *testing.T, f *e2eFixture, userID string) {
	t.Helper()
	ctx := context.Background()
	u, err := f.repo.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := auth.ClaimUnverifiedAccount(ctx, f.repo, u, auth.InboxProofTakeover); err != nil || !claimed {
		t.Fatalf("claim = (%v, %v); want (true, nil)", claimed, err)
	}
}

func foundOrg(t *testing.T, f *e2eFixture, orgID, userID string) {
	t.Helper()
	now := time.Now().UTC()
	if _, err := f.repo.CreateMembership(context.Background(), domain.NewMembership{
		ID: uuid.NewString(), OrganizationID: orgID, UserID: userID,
		Role: auth.RoleOwner, Status: domain.MembershipActive,
		CreatedAt: now, UpdatedAt: now, OwnerRoleAuthorized: true,
	}); err != nil {
		t.Fatalf("seed owner membership: %v", err)
	}
}

func TestSamlACS_MembershipFromBeforeTheClaimNoLongerAdmitsTheOrgsConnection(t *testing.T) {
	f := newE2E(t)
	org, conn, idp := selfServiceOrg(t, f, true)
	sq := registerSquat(t, f)
	joinOrg(t, f, org.ID, sq.user.ID)

	claimByTakeover(t, f, sq.user.ID)

	if m, _ := f.repo.GetMembershipByOrgUser(context.Background(), org.ID, sq.user.ID); m != nil {
		t.Fatalf("the claim must remove a membership in an org with no verified domain for the address; got %+v", m)
	}
	if res := idpInitiatedACS(t, f, idp, conn.ID); res.StatusCode != http.StatusForbidden {
		t.Fatalf("ACS status = %d; want 403", res.StatusCode)
	}
	if exts, _ := f.repo.ListExternalIdentitiesByUser(context.Background(), sq.user.ID); len(exts) != 0 {
		t.Fatalf("the claimed account was linked to the registrant's IdP")
	}
}

func TestSamlACS_OrgFoundedBeforeTheClaimCannotSignTheOwnerIn(t *testing.T) {
	f := newE2E(t)
	org, conn, idp := selfServiceOrg(t, f, true)
	sq := registerSquat(t, f)
	foundOrg(t, f, org.ID, sq.user.ID)

	claimByTakeover(t, f, sq.user.ID)

	if m, _ := f.repo.GetMembershipByOrgUser(context.Background(), org.ID, sq.user.ID); m == nil {
		t.Fatal("setup: the last owner's membership cannot be removed and should still be there")
	}
	if res := idpInitiatedACS(t, f, idp, conn.ID); res.StatusCode != http.StatusForbidden {
		t.Fatalf("ACS status = %d; want 403", res.StatusCode)
	}
	if exts, _ := f.repo.ListExternalIdentitiesByUser(context.Background(), sq.user.ID); len(exts) != 0 {
		t.Fatalf("the claimed account was linked to the registrant's IdP")
	}
}

func TestSamlACS_MembershipFormedAfterTheClaimStillAdmitsTheOrgsConnection(t *testing.T) {
	f := newE2E(t)
	org, conn, idp := selfServiceOrg(t, f, true)
	sq := registerSquat(t, f)
	claimByTakeover(t, f, sq.user.ID)
	joinOrg(t, f, org.ID, sq.user.ID)

	if res := idpInitiatedACS(t, f, idp, conn.ID); res.StatusCode != http.StatusFound {
		t.Fatalf("ACS status = %d; want 302 for a member who joined after the claim", res.StatusCode)
	}
}
