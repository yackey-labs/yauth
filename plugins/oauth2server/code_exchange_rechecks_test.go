package oauth2server_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/domain"
)

// gatedClient registers a confidential client that enforces group assignment,
// assigns it a group and puts userID in that group. It returns the client and
// the group.
func (h *harness) gatedClient(t *testing.T, adminCookie, userID, redirect string) (cid, secret, groupID string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	cid, secret, _ = h.createClient(t, adminCookie, `{"name":"gated","redirect_uris":["`+redirect+`"],"grant_types":["authorization_code"],"scopes":["openid"],"is_public":false,"token_endpoint_auth_method":"client_secret_post","enforce_group_assignment":true}`)
	org, err := h.repo.CreateOrganization(ctx, domain.NewOrganization{ID: uuid.NewString(), Name: "Acme", Slug: "acme-" + uuid.NewString()[:8], CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	g, err := h.repo.CreateGroup(ctx, domain.NewGroup{ID: uuid.NewString(), OrganizationID: org.ID, Name: "eng", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.repo.AssignClientGroup(ctx, cid, g.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := h.repo.AddGroupMember(ctx, g.ID, userID, now); err != nil {
		t.Fatal(err)
	}
	return cid, secret, g.ID
}

func TestCodeExchange_RefusedOnceUserLeavesAssignedGroup(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	uid, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret, gid := h.gatedClient(t, adminCookie, uid, redirect)

	code := h.authorizeAndConsent(t, userCookie, cid, redirect, "openid", pkceS256(claimsTestVerifier), "s", "")
	if err := h.repo.RemoveGroupMember(context.Background(), gid, uid); err != nil {
		t.Fatal(err)
	}

	status, body := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, redirect, cid, secret, claimsTestVerifier), "", "")
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("exchange after leaving the group: %d %v, want 400 invalid_grant", status, body)
	}
}

func TestCodeExchange_RefusedOnceClientBanned(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, secret := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	code := h.authorizeAndConsent(t, userCookie, cid, redirect, "openid", pkceS256(claimsTestVerifier), "s", "")
	if st, _ := h.adminPost(t, "/api/auth/oauth2/clients/"+cid+"/ban", adminCookie, `{"reason":"abuse"}`); st != http.StatusOK {
		t.Fatalf("ban: %d", st)
	}

	status, body := h.postForm(t, "/api/auth/oauth/token", exchangeForm(code, redirect, cid, secret, claimsTestVerifier), "", "")
	if status == http.StatusOK {
		t.Fatalf("a banned client exchanged its code: %v", body)
	}
}

func TestConsent_RefusedOnceUserLeavesAssignedGroup(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	uid, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, _, gid := h.gatedClient(t, adminCookie, uid, redirect)

	reqID, csrf := h.pendingConsent(t, userCookie, cid, redirect, "openid")
	if err := h.repo.RemoveGroupMember(context.Background(), gid, uid); err != nil {
		t.Fatal(err)
	}
	status, loc := h.answerConsent(t, userCookie, reqID, csrf, true)
	if status == http.StatusOK && queryParam(loc, "code") != "" {
		t.Fatalf("consent minted a code for a user no longer assigned: %s", loc)
	}
}

func TestConsent_RefusedWithoutRedirectOnceClientBanned(t *testing.T) {
	h := newHarness(t)
	_, adminCookie := h.seedUser(t, "admin@idp.test", "admin")
	_, userCookie := h.seedUser(t, "alice@idp.test", "user")
	const redirect = "https://app.example/cb"
	cid, _ := h.confidentialClient(t, adminCookie, redirect, `["openid"]`)

	reqID, csrf := h.pendingConsent(t, userCookie, cid, redirect, "openid")
	if st, _ := h.adminPost(t, "/api/auth/oauth2/clients/"+cid+"/ban", adminCookie, `{"reason":"abuse"}`); st != http.StatusOK {
		t.Fatalf("ban: %d", st)
	}
	status, loc := h.answerConsent(t, userCookie, reqID, csrf, true)
	if status != http.StatusBadRequest || loc != "" {
		t.Fatalf("consent for a banned client: got %d redirecting to %q, want 400 and no redirect", status, loc)
	}
}
