package scim

import (
	"context"
	"net/http"
	"testing"
)

// TestSCIM_IdempotentCreateRefusesStaleLink pins the offboarding invariant:
// when a SCIM external-identity link outlives its membership, a re-POST must
// not answer 200 "active" for a user with no membership. The IdP would record
// provisioning as complete while the user has no access.
func TestSCIM_IdempotentCreateRefusesStaleLink(t *testing.T) {
	app := newTestApp(t)
	ctx := context.Background()
	const email = "stale@example.com"
	create := func() (int, string) {
		resp := app.do(t, http.MethodPost, usersPath(app.orgA.orgID), app.orgA.apiKey, map[string]any{
			"schemas":    []string{CoreUserSchema},
			"userName":   email,
			"externalId": "ext-stale-1",
		})
		defer resp.Body.Close()
		b := decodeJSON(t, resp)
		id, _ := b["id"].(string)
		return resp.StatusCode, id
	}
	code, userID := create()
	if code != http.StatusCreated || userID == "" {
		t.Fatalf("first POST: %d id=%q", code, userID)
	}
	m, err := app.repo.GetMembershipByOrgUser(ctx, app.orgA.orgID, userID)
	if err != nil || m == nil {
		t.Fatalf("first POST created no membership: %v", err)
	}
	if err := app.repo.DeleteMembership(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	code2, id2 := create()
	if code2 != http.StatusCreated || id2 == "" {
		t.Fatalf("re-POST after removal = %d id=%q, want 201 re-provision", code2, id2)
	}
	m2, err := app.repo.GetMembershipByOrgUser(ctx, app.orgA.orgID, id2)
	if err != nil || m2 == nil {
		t.Fatalf("re-provision created no membership: %v", err)
	}
}

// TestParseAPIKeyToken_AcceptsBothPrefixLengths pins the SCIM authenticator to
// the same key format as apikey.ParseHeader: new 16-hex prefixes and legacy
// 8-hex prefixes.
func TestParseAPIKeyToken_AcceptsBothPrefixLengths(t *testing.T) {
	secret := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, prefix := range []string{"deadbeef", "deadbeefdeadbeef"} {
		gotPrefix, gotSecret, ok := parseAPIKeyToken("yak_"+prefix+"_"+secret, "yak")
		if !ok || gotPrefix != prefix || gotSecret != secret {
			t.Errorf("parseAPIKeyToken(prefix=%d) = (%q,%q,%v)", len(prefix), gotPrefix, gotSecret, ok)
		}
	}
}
