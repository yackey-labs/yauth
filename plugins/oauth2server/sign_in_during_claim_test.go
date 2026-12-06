package oauth2server_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// claimBeforeRefreshStored, once armed, runs the mailbox owner's takeover claim
// of the account just before the token endpoint stores the next refresh token:
// the grant has already been checked, and the claim lands before the tokens
// are issued. It remembers the refresh tokens stored after the claim.
type claimBeforeRefreshStored struct {
	repo.Repository
	mem         *memrepo.Repo
	t           *testing.T
	userID      string
	armed       bool
	claimed     bool
	lateRefresh []string
}

func (r *claimBeforeRefreshStored) CreateRefreshToken(ctx context.Context, in domain.NewRefreshToken) error {
	if r.armed && !r.claimed {
		r.claimed = true
		u, err := r.mem.GetUserByID(ctx, r.userID)
		if err != nil {
			r.t.Fatal(err)
		}
		if _, err := auth.ClaimUnverifiedAccount(ctx, r.mem, u, auth.InboxProofTakeover); err != nil {
			r.t.Fatal(err)
		}
	}
	if r.claimed {
		r.lateRefresh = append(r.lateRefresh, in.TokenHash)
	}
	return r.Repository.CreateRefreshToken(ctx, in)
}

func newClaimRaceHarness(t *testing.T) (*harness, *claimBeforeRefreshStored) {
	t.Helper()
	w := &claimBeforeRefreshStored{t: t}
	h := newHarnessWrapped(t, func(r repo.Repository) repo.Repository {
		w.Repository = r
		w.mem = r.(*memrepo.Repo)
		return w
	})
	return h, w
}

func (r *claimBeforeRefreshStored) assertLateRefreshTokensRevoked(t *testing.T) {
	t.Helper()
	for _, h := range r.lateRefresh {
		if rt, _ := r.mem.GetRefreshTokenByHash(context.Background(), h); rt != nil && !rt.Revoked {
			t.Error("a refresh token stored after the claim is still live")
		}
	}
}

func TestAuthorizationCodeRedeemedWhileATakeoverClaimRunsGetsNoTokens(t *testing.T) {
	h, w := newClaimRaceHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, clientSecret := h.codeClient(t, adminCookie)
	userID, registrantCookie := h.seedRegistrant(t, "victim@idp.test")
	verifier := "registrant-code-verifier-43-chars-long-okay!"
	code := h.authorizeAndConsent(t, registrantCookie, clientID, claimRedirect, "openid read", pkceS256(verifier), "s", "")
	w.userID, w.armed = userID, true

	status, body := h.redeemCode(t, clientID, clientSecret, code, verifier)
	if !w.claimed {
		t.Fatal("the claim never ran inside the exchange")
	}
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("exchange = %d %v, want invalid_grant", status, body)
	}
	w.assertLateRefreshTokensRevoked(t)
}

func TestRefreshGrantRotatedWhileATakeoverClaimRunsGetsNoTokens(t *testing.T) {
	h, w := newClaimRaceHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, clientSecret := h.codeClient(t, adminCookie)
	userID, registrantCookie := h.seedRegistrant(t, "victim@idp.test")
	verifier := "registrant-code-verifier-43-chars-long-okay!"
	code := h.authorizeAndConsent(t, registrantCookie, clientID, claimRedirect, "openid read", pkceS256(verifier), "s", "")
	status, tokens := h.redeemCode(t, clientID, clientSecret, code, verifier)
	refresh, _ := tokens["refresh_token"].(string)
	if status != http.StatusOK || refresh == "" {
		t.Fatalf("setup: exchange = %d %v", status, tokens)
	}
	w.userID, w.armed = userID, true

	status, body := h.refreshGrant(t, clientID, clientSecret, refresh)
	if !w.claimed {
		t.Fatal("the claim never ran inside the rotation")
	}
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("refresh = %d %v, want invalid_grant", status, body)
	}
	w.assertLateRefreshTokensRevoked(t)
}

func TestDeviceApprovalRedeemedWhileATakeoverClaimRunsGetsNoTokens(t *testing.T) {
	h, w := newClaimRaceHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	clientID, clientSecret := h.codeClient(t, adminCookie)
	userID, registrantCookie := h.seedRegistrant(t, "victim@idp.test")
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("scope", "openid read")
	status, da := h.postForm(t, "/api/auth/oauth/device/code", form, "", "")
	if status != http.StatusOK {
		t.Fatalf("device/code: %d %v", status, da)
	}
	if status, body := h.deviceApprove(t, registrantCookie, da["user_code"].(string)); status != http.StatusOK {
		t.Fatalf("registrant approves: %d %v", status, body)
	}
	w.userID, w.armed = userID, true

	poll := url.Values{}
	poll.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	poll.Set("device_code", da["device_code"].(string))
	poll.Set("client_id", clientID)
	poll.Set("client_secret", clientSecret)
	status, body := h.postForm(t, "/api/auth/oauth/token", poll, "", "")
	if !w.claimed {
		t.Fatal("the claim never ran inside the redemption")
	}
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("redemption = %d %v, want invalid_grant", status, body)
	}
	w.assertLateRefreshTokensRevoked(t)
}
