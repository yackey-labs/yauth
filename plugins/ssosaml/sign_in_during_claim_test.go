package ssosaml

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// claimWhileLinkInUse, once armed, runs the mailbox owner's takeover claim of
// the account right after a sign-in has accepted its SSO link: the claim
// removes the link the sign-in already read.
type claimWhileLinkInUse struct {
	*memrepo.Repo
	t       *testing.T
	userID  string
	armed   bool
	claimed bool
}

func (r *claimWhileLinkInUse) UpdateExternalIdentityLastLogin(ctx context.Context, id string, at time.Time) error {
	if r.armed && !r.claimed {
		r.claimed = true
		u, err := r.Repo.GetUserByID(ctx, r.userID)
		if err != nil {
			r.t.Fatal(err)
		}
		if _, err := auth.ClaimUnverifiedAccount(ctx, r.Repo, u, auth.InboxProofTakeover); err != nil {
			r.t.Fatal(err)
		}
	}
	return r.Repo.UpdateExternalIdentityLastLogin(ctx, id, at)
}

func TestSamlACS_LinkCheckedBeforeATakeoverClaimGetsNoSessionOrMembership(t *testing.T) {
	ctx := context.Background()
	r := &claimWhileLinkInUse{Repo: memrepo.New(), t: t}
	f := newE2EOn(t, r)
	first := driveACS(t, f)
	_ = first.Body.Close()
	if first.StatusCode != http.StatusFound {
		t.Fatalf("setup: first sign-in = %d", first.StatusCode)
	}
	u, err := r.GetUserByEmail(ctx, theAssertedEmail)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := r.GetMembershipByOrgUser(ctx, f.org.ID, u.ID); m != nil {
		if err := r.DeleteMembership(ctx, m.ID); err != nil {
			t.Fatal(err)
		}
	}
	unverified := false
	if _, err := r.UpdateUser(ctx, u.ID, domain.UpdateUser{EmailVerified: &unverified}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.DeleteUserSessions(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	r.userID, r.armed = u.ID, true

	res := driveACS(t, f)
	_ = res.Body.Close()
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("ACS = %d, want 401", res.StatusCode)
	}
	if n := sessionCountFor(t, f, u.ID); n != 0 {
		t.Errorf("%d sessions remain on the claimed account", n)
	}
	if m, _ := r.GetMembershipByOrgUser(ctx, f.org.ID, u.ID); m != nil {
		t.Errorf("the sign-in left the claimed account a membership in the connection's org: %+v", m)
	}
}
