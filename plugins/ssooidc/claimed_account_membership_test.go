package ssooidc

// Whoever registered an address before its owner proved it could have founded
// or joined an org and wired its connection to an IdP of their own. Once the
// owner claims the account, that membership must not let the connection back
// in.

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
)

func claimByTakeover(t *testing.T, r repo.Repository, userID string) {
	t.Helper()
	ctx := context.Background()
	u, err := r.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := auth.ClaimUnverifiedAccount(ctx, r, u, auth.InboxProofTakeover); err != nil || !claimed {
		t.Fatalf("claim = (%v, %v); want (true, nil)", claimed, err)
	}
}

// becomeSoleOwner makes userID the org's only owner, the position of someone
// who founded it.
func becomeSoleOwner(t *testing.T, r repo.Repository, orgID, userID string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	others, err := r.ListMembershipsByOrg(ctx, orgID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.CreateMembership(ctx, domain.NewMembership{
		ID: uuid.NewString(), OrganizationID: orgID, UserID: userID,
		Role: auth.RoleOwner, Status: domain.MembershipActive,
		CreatedAt: now, UpdatedAt: now, OwnerRoleAuthorized: true,
	}); err != nil {
		t.Fatal(err)
	}
	for _, m := range others {
		if err := r.DeleteMembership(ctx, m.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func assertConnectionRefused(t *testing.T, resp *http.Response) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d %s; want 403", resp.StatusCode, body)
	}
}

func TestSsoCallback_MembershipFromBeforeTheClaimNoLongerAdmitsTheOrgsConnection(t *testing.T) {
	const email = "victim@corp.example"
	_, srv, r, conn, idp := setupForLogin(t)
	sq := registerSquat(t, r, email)
	joinOrg(t, r, conn.OrganizationID, sq.user.ID)

	claimByTakeover(t, r, sq.user.ID)

	if m, _ := r.GetMembershipByOrgUser(context.Background(), conn.OrganizationID, sq.user.ID); m != nil {
		t.Fatalf("the claim must remove a membership in an org with no verified domain for the address; got %+v", m)
	}
	idp.overrideEmail = email
	idp.overrideExtraSub = "registrant-idp-sub"
	state, nonce := beginLogin(t, srv, "acme")
	idp.overrideNonce = nonce
	assertConnectionRefused(t, callback(t, srv, state))
	if ident := ssoLinkFor(t, r, idp, "registrant-idp-sub"); ident != nil {
		t.Fatal("the claimed account was linked to the registrant's IdP")
	}
}

func TestSsoCallback_OrgFoundedBeforeTheClaimCannotSignTheOwnerIn(t *testing.T) {
	const email = "victim@corp.example"
	_, srv, r, conn, idp := setupForLogin(t)
	sq := registerSquat(t, r, email)
	becomeSoleOwner(t, r, conn.OrganizationID, sq.user.ID)

	claimByTakeover(t, r, sq.user.ID)

	if m, _ := r.GetMembershipByOrgUser(context.Background(), conn.OrganizationID, sq.user.ID); m == nil {
		t.Fatal("setup: the last owner's membership cannot be removed and should still be there")
	}
	idp.overrideEmail = email
	idp.overrideExtraSub = "registrant-idp-sub"
	state, nonce := beginLogin(t, srv, "acme")
	idp.overrideNonce = nonce
	assertConnectionRefused(t, callback(t, srv, state))
	if ident := ssoLinkFor(t, r, idp, "registrant-idp-sub"); ident != nil {
		t.Fatal("the claimed account was linked to the registrant's IdP")
	}
}
