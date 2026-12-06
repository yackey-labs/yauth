package passkey

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/events"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

func claimNow(t *testing.T, r *memrepo.Repo, userID string) {
	t.Helper()
	ctx := context.Background()
	u, err := r.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ClaimUnverifiedAccount(ctx, r, u, auth.InboxProofTakeover); err != nil {
		t.Fatal(err)
	}
}

// claimBeforeSessionStored runs the mailbox owner's takeover claim just before
// the registrant's verified assertion stores its session.
type claimBeforeSessionStored struct {
	*memrepo.Repo
	t       *testing.T
	claimed bool
}

func (r *claimBeforeSessionStored) CreateSession(ctx context.Context, in domain.NewSession) error {
	if !r.claimed {
		r.claimed = true
		claimNow(r.t, r.Repo, in.UserID)
	}
	return r.Repo.CreateSession(ctx, in)
}

// claimThenRequireMfa runs the claim while the second-factor gate stores its
// challenge, then asks for the second factor.
type claimThenRequireMfa struct {
	t *testing.T
	r *memrepo.Repo
}

func (h claimThenRequireMfa) Handle(_ context.Context, ev events.AuthEvent) (events.Decision, error) {
	if ev.Type != events.EventLoginSucceeded {
		return events.Continue(), nil
	}
	claimNow(h.t, h.r, *ev.UserID)
	return events.RequireMfa(*ev.UserID, "pending-during-claim"), nil
}

func assertRefusedAsUnauthorized(t *testing.T, err error) {
	t.Helper()
	var se huma.StatusError
	if !errors.As(err, &se) || se.GetStatus() != http.StatusUnauthorized {
		t.Fatalf("err = %v, want a 401", err)
	}
}

func TestPasskeyLogin_AssertionCheckedBeforeATakeoverClaimGetsNoSession(t *testing.T) {
	r := &claimBeforeSessionStored{Repo: memrepo.New(), t: t}
	host := newPipelineHost(r)
	u := seedUser(t, r.Repo, "victim@corp.example")

	_, cookie, err := finish(t, newPlugin(t, nil), host, u)
	if !r.claimed {
		t.Fatal("the claim never ran inside the sign-in")
	}
	assertRefusedAsUnauthorized(t, err)
	if cookie != "" {
		t.Error("the registrant was handed a session cookie")
	}
	if n := sessionCount(t, r.Repo); n != 0 {
		t.Errorf("%d sessions remain on the claimed account", n)
	}
}

func TestPasskeyLogin_AssertionCheckedBeforeATakeoverClaimGetsNoMFAChallenge(t *testing.T) {
	r := memrepo.New()
	host := newPipelineHost(r)
	host.gates = append(host.gates, claimThenRequireMfa{t: t, r: r})
	u := seedUser(t, r, "victim@corp.example")

	out, _, err := finish(t, newPlugin(t, boolPtr(false)), host, u)
	assertRefusedAsUnauthorized(t, err)
	if out != nil && out.Body.PendingSessionID != "" {
		t.Error("the registrant was handed a pending MFA challenge")
	}
}
