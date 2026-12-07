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
	code2, _ := create()
	if code2 == http.StatusOK {
		t.Fatal("re-POST answered 200 for a user with no membership")
	}
	if code2 != http.StatusNotFound {
		t.Fatalf("re-POST status = %d, want 404", code2)
	}
}
