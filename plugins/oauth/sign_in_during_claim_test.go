package oauth_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugins/oauth"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// claimBeforeSessionStored, once armed, runs the mailbox owner's takeover claim
// just before the next session is stored.
type claimBeforeSessionStored struct {
	*memrepo.Repo
	t       *testing.T
	armed   bool
	claimed bool
}

func (r *claimBeforeSessionStored) CreateSession(ctx context.Context, in domain.NewSession) error {
	if r.armed && !r.claimed {
		r.claimed = true
		u, err := r.Repo.GetUserByID(ctx, in.UserID)
		if err != nil {
			r.t.Fatal(err)
		}
		if _, err := auth.ClaimUnverifiedAccount(ctx, r.Repo, u, auth.InboxProofTakeover); err != nil {
			r.t.Fatal(err)
		}
	}
	return r.Repo.CreateSession(ctx, in)
}

func TestOAuthLinkCheckedBeforeATakeoverClaimGetsNoSession(t *testing.T) {
	ctx := context.Background()
	r := &claimBeforeSessionStored{Repo: memrepo.New(), t: t}
	s := newStackOnRepo(t, newProviderServer(t), oauth.UserInfo{ProviderUserID: "registrant-sub", Email: "registrant@elsewhere.example", EmailVerified: true}, nil, false, "", r)
	now := time.Now().UTC()
	u, err := r.CreateUser(ctx, domain.NewUser{ID: "squatted", Email: "victim@corp.example", Role: "user", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CreateOAuthAccount(ctx, domain.NewOAuthAccount{ID: "registrant-link", UserID: u.ID, Provider: "fake", ProviderUserID: "registrant-sub", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	r.armed = true

	cbURL, _ := followAuthorizeAndExtractCallback(t, s, "")
	res, err := s.client.Get(cbURL)
	if err != nil {
		t.Fatal(err)
	}
	body := drainBody(res)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("callback = %d %s, want 401", res.StatusCode, body)
	}
	if _, n, _ := r.ListSessions(ctx, domain.ListSessionsFilters{UserID: &u.ID}); n != 0 {
		t.Errorf("%d sessions remain on the claimed account", n)
	}
}
