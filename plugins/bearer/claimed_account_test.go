package bearer_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

func sessionStatus(t *testing.T, s *stack, accessToken string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, s.srv.URL+"/api/auth/session", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	res.Body.Close()
	return res.StatusCode
}

func issueAccessToken(t *testing.T, s *stack, password string) string {
	t.Helper()
	res := s.post(t, &http.Client{}, "/api/auth/token", map[string]string{"email": testEmail, "password": password})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/token: %d (%s)", res.StatusCode, drain(res))
	}
	pair := decode(t, res)
	if pair.AccessToken == "" {
		t.Fatalf("/token returned no access token: %+v", pair)
	}
	return pair.AccessToken
}

func claim(t *testing.T, r *memrepo.Repo, uid string, proof auth.InboxProof) {
	t.Helper()
	u, err := r.GetUserByID(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := auth.ClaimUnverifiedAccount(context.Background(), r, u, proof); err != nil || !claimed {
		t.Fatalf("claim = (%v, %v); want (true, nil)", claimed, err)
	}
}

func TestAccessTokenIssuedBeforeATakeoverClaimStopsAuthenticating(t *testing.T) {
	s, r, uid := newVerificationStack(t, false, false)
	registrantToken := issueAccessToken(t, s, testPassword)
	if got := sessionStatus(t, s, registrantToken); got != http.StatusOK {
		t.Fatalf("setup: registrant's access token = %d, want 200", got)
	}

	claim(t, r, uid, auth.InboxProofTakeover)

	if got := sessionStatus(t, s, registrantToken); got != http.StatusUnauthorized {
		t.Fatalf("registrant's access token after the owner's claim = %d, want 401", got)
	}

	const ownerPassword = "owner chose this one"
	hash, err := auth.HashPassword(ownerPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.UpsertPassword(context.Background(), domain.NewPassword{UserID: uid, PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	stored, _ := r.GetUserByID(context.Background(), uid)
	time.Sleep(time.Until(stored.ClaimedAt.Truncate(time.Second).Add(time.Second)))
	if got := sessionStatus(t, s, issueAccessToken(t, s, ownerPassword)); got != http.StatusOK {
		t.Fatalf("owner's access token issued after the claim = %d, want 200", got)
	}
}

func TestAccessTokenSurvivesAVerificationLinkClaim(t *testing.T) {
	s, r, uid := newVerificationStack(t, false, false)
	token := issueAccessToken(t, s, testPassword)

	claim(t, r, uid, auth.InboxProofConfirmation)

	if got := sessionStatus(t, s, token); got != http.StatusOK {
		t.Fatalf("access token after a verification-link claim = %d, want 200", got)
	}
}
