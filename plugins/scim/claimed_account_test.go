package scim

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
)

const (
	claimedAddress  = "victim@mail.example"
	attackerAddress = "owned@attacker.example"
)

// seedOrgFoundedBy builds the org a registrant founds while holding someone
// else's unproved address: the account is its sole owner, the org has
// verified a domain the registrant controls, and it has a SCIM key.
func seedOrgFoundedBy(t *testing.T, app *testApp, founderID, verifiedDomain string) tenant {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	org, err := app.repo.CreateOrganization(ctx, domain.NewOrganization{
		ID: uuid.NewString(), Name: "founded", Slug: "founded-" + uuid.NewString()[:6], CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	joinOrg(t, app, org.ID, founderID, auth.RoleOwner, domain.MembershipActive)
	seedVerifiedDomain(t, app, org.ID, verifiedDomain)

	const prefix, secret = "c1a1fed0", "fedcba9876543210fedcba9876543210"
	orgID, role := org.ID, "admin"
	if err := app.repo.CreateAPIKey(ctx, domain.NewAPIKey{
		ID:              uuid.NewString(),
		OrganizationID:  &orgID,
		KeyPrefix:       prefix,
		KeyHash:         hashSecret(secret),
		Name:            "SCIM connector founded",
		Role:            &role,
		CreatedAt:       now,
		CreatedByUserID: founderID,
	}); err != nil {
		t.Fatalf("create api key: %v", err)
	}
	return tenant{orgID: org.ID, adminID: founderID, apiKey: "yak_" + prefix + "_" + secret}
}

// seedClaimedFounder registers claimedAddress unverified, has that account
// found an org that verified verifiedDomain, then lets the mailbox owner take
// the account over.
func seedClaimedFounder(t *testing.T, app *testApp, verifiedDomain string) (*domain.User, tenant) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	u, err := app.repo.CreateUser(ctx, domain.NewUser{
		ID: uuid.NewString(), Email: claimedAddress, Role: "user", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("create registrant: %v", err)
	}
	founded := seedOrgFoundedBy(t, app, u.ID, verifiedDomain)
	if claimed, err := auth.ClaimUnverifiedAccount(ctx, app.repo, &u, auth.InboxProofTakeover); err != nil || !claimed {
		t.Fatalf("claim = (%v, %v); want (true, nil)", claimed, err)
	}
	if m, _ := app.repo.GetMembershipByOrgUser(ctx, founded.orgID, u.ID); m == nil {
		t.Fatal("precondition: the last owner's membership survives the claim")
	}
	return &u, founded
}

func TestScimKeyOfAnOrgFoundedBeforeTheClaimCannotRepointTheOwnersLogin(t *testing.T) {
	app := newTestApp(t)
	owner, founded := seedClaimedFounder(t, app, "attacker.example")

	resp := app.do(t, "PUT", userPath(founded.orgID, owner.ID), founded.apiKey, map[string]any{
		"schemas":  []string{CoreUserSchema},
		"userName": attackerAddress,
		"emails":   []map[string]any{{"value": attackerAddress, "primary": true}},
	})
	resp.Body.Close() //nolint:errcheck

	if u := mustUser(t, app, owner.ID); u.Email != claimedAddress {
		t.Fatalf("the founded org's SCIM key moved the owner's login to %q", u.Email)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d; want 404, as for any account outside the org", resp.StatusCode)
	}
}

func TestScimKeyOfAnOrgFoundedBeforeTheClaimCannotReachTheOwner(t *testing.T) {
	cases := []struct {
		name   string
		method string
		body   func(owner *domain.User) any
		path   func(orgID, ownerID string) string
		want   int
	}{
		{"read", "GET", nil, userPath, http.StatusNotFound},
		{"deactivate", "PATCH", func(*domain.User) any {
			return map[string]any{
				"schemas":    []string{PatchOpSchema},
				"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
			}
		}, userPath, http.StatusNotFound},
		{"remove from org", "DELETE", nil, userPath, http.StatusNotFound},
		{"adopt by address", "POST", func(*domain.User) any {
			return map[string]any{"schemas": []string{CoreUserSchema}, "userName": claimedAddress}
		}, func(orgID, _ string) string { return usersPath(orgID) }, http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			app := newTestApp(t)
			owner, founded := seedClaimedFounder(t, app, "attacker.example")
			var body any
			if tc.body != nil {
				body = tc.body(owner)
			}
			resp := app.do(t, tc.method, tc.path(founded.orgID, owner.ID), founded.apiKey, body)
			resp.Body.Close() //nolint:errcheck
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d; want %d", resp.StatusCode, tc.want)
			}
			u := mustUser(t, app, owner.ID)
			if u.SuspendedAt != nil {
				t.Fatal("the founded org's SCIM key suspended the owner")
			}
			if m, _ := app.repo.GetMembershipByOrgUser(context.Background(), founded.orgID, owner.ID); m == nil || m.Status != domain.MembershipActive {
				t.Fatalf("the founded org's SCIM key changed the owner's own membership: %+v", m)
			}
		})
	}
}

func TestScimListOfAnOrgFoundedBeforeTheClaimOmitsTheOwner(t *testing.T) {
	app := newTestApp(t)
	_, founded := seedClaimedFounder(t, app, "attacker.example")

	got := decodeJSON(t, app.do(t, "GET", usersPath(founded.orgID), founded.apiKey, nil))
	if res, _ := got["Resources"].([]any); len(res) != 0 {
		t.Fatalf("the founded org's SCIM list shows the claimed owner: %v", res)
	}
}

func TestScimKeyOfAnOrgWhoseVerifiedDomainCoversTheAddressStillManagesTheClaimedOwner(t *testing.T) {
	app := newTestApp(t)
	owner, founded := seedClaimedFounder(t, app, "mail.example")

	resp := app.do(t, "GET", userPath(founded.orgID, owner.ID), founded.apiKey, nil)
	resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d; an org that verified the address's own domain keeps its say over the account", resp.StatusCode)
	}
}

func TestScimLookupOfAnAccountOutsideTheOrgAnswersAsIfItDidNotExist(t *testing.T) {
	app := newTestApp(t)
	outsider := decodeJSON(t, app.do(t, "GET", userPath(app.orgA.orgID, app.orgB.adminID), app.orgA.apiKey, nil))
	missing := decodeJSON(t, app.do(t, "GET", userPath(app.orgA.orgID, uuid.NewString()), app.orgA.apiKey, nil))
	if outsider["status"] != missing["status"] || outsider["detail"] != missing["detail"] {
		t.Fatalf("another org's account (%v) reads differently from no account (%v)", outsider, missing)
	}
}
