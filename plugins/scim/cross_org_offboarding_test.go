// A person can belong to several orgs, each with its own SCIM connector. One
// org's deprovisioning (active:false) suspends the whole account, so a routine
// sync from a different org must not be able to lift it, and the deprovisioning
// org's groups must stop granting app access and group claims.
package scim

import (
	"context"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/domain"
)

// crossOrgFixture is a user provisioned by org A who is also a member of org B,
// with one group (and one group-gated client) in each org.
type crossOrgFixture struct {
	userID  string
	clientA string
	clientB string
}

func createScimGroupInOrg(t *testing.T, app *testApp, org tenant, name string, memberIDs ...string) string {
	t.Helper()
	members := make([]map[string]any, 0, len(memberIDs))
	for _, id := range memberIDs {
		members = append(members, map[string]any{"value": id})
	}
	resp := app.do(t, "POST", groupsPath(org.orgID), org.apiKey, map[string]any{
		"schemas":     []string{CoreGroupSchema},
		"displayName": name,
		"members":     members,
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck
		t.Fatalf("create group %s: %d body=%s", name, resp.StatusCode, body)
	}
	gid, _ := decodeJSON(t, resp)["id"].(string)
	if gid == "" {
		t.Fatalf("create group %s: no id", name)
	}
	return gid
}

func gateClientOnGroup(t *testing.T, app *testApp, groupID string) string {
	t.Helper()
	clientID := "client-" + uuid.NewString()[:8]
	if err := app.repo.AssignClientGroup(context.Background(), clientID, groupID, time.Now().UTC()); err != nil {
		t.Fatalf("assign client group: %v", err)
	}
	return clientID
}

func seedCrossOrgUser(t *testing.T, app *testApp, email string) crossOrgFixture {
	t.Helper()
	uid := seedScimUser(t, app, email)
	joinOrg(t, app, app.orgB.orgID, uid, "member", domain.MembershipActive)
	f := crossOrgFixture{
		userID:  uid,
		clientA: gateClientOnGroup(t, app, createScimGroupInOrg(t, app, app.orgA, "engineering", uid)),
		clientB: gateClientOnGroup(t, app, createScimGroupInOrg(t, app, app.orgB, "finance", uid)),
	}
	f.assertAppAccess(t, app, f.clientA, true)
	f.assertAppAccess(t, app, f.clientB, true)
	return f
}

func (f crossOrgFixture) assertAppAccess(t *testing.T, app *testApp, clientID string, want bool) {
	t.Helper()
	got, err := app.repo.UserInAssignedGroup(context.Background(), clientID, f.userID)
	if err != nil {
		t.Fatalf("UserInAssignedGroup: %v", err)
	}
	if got != want {
		t.Fatalf("app access to %s = %v, want %v", clientID, got, want)
	}
}

func (f crossOrgFixture) groupNames(t *testing.T, app *testApp) []string {
	t.Helper()
	names, err := app.repo.ListGroupNamesForUser(context.Background(), f.userID)
	if err != nil {
		t.Fatalf("ListGroupNamesForUser: %v", err)
	}
	return names
}

func (f crossOrgFixture) suspended(t *testing.T, app *testApp) bool {
	t.Helper()
	u, err := app.repo.GetUserByID(context.Background(), f.userID)
	if err != nil || u == nil {
		t.Fatalf("get user: %v", err)
	}
	return u.SuspendedAt != nil
}

func patchActive(t *testing.T, app *testApp, org tenant, userID string, active bool) {
	t.Helper()
	resp := app.do(t, "PATCH", userPath(org.orgID, userID), org.apiKey, map[string]any{
		"schemas":    []string{PatchOpSchema},
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": active}},
	})
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck
		t.Fatalf("PATCH active=%v from %s: %d body=%s", active, org.orgID, resp.StatusCode, body)
	}
	resp.Body.Close() //nolint:errcheck
}

func TestScimReactivationFromAnotherOrg_KeepsAccountSuspended(t *testing.T) {
	app := newTestApp(t)
	f := seedCrossOrgUser(t, app, "two-orgs@x.com")

	patchActive(t, app, app.orgB, f.userID, false)
	if !f.suspended(t, app) {
		t.Fatalf("precondition: org B's active:false should suspend the account")
	}

	patchActive(t, app, app.orgA, f.userID, true)

	if !f.suspended(t, app) {
		t.Fatalf("org A's active:true lifted the suspension org B's deprovisioning imposed")
	}
	f.assertAppAccess(t, app, f.clientB, false)
}

func TestScimRoutinePutFromAnotherOrg_KeepsAccountSuspended(t *testing.T) {
	app := newTestApp(t)
	f := seedCrossOrgUser(t, app, "routine-put@x.com")

	patchActive(t, app, app.orgB, f.userID, false)

	resp := app.do(t, "PUT", userPath(app.orgA.orgID, f.userID), app.orgA.apiKey, map[string]any{
		"schemas":  []string{CoreUserSchema},
		"userName": "routine-put@x.com",
		"emails":   []map[string]any{{"value": "routine-put@x.com", "primary": true}},
	})
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck
		t.Fatalf("org A PUT: %d body=%s", resp.StatusCode, body)
	}
	resp.Body.Close() //nolint:errcheck

	if !f.suspended(t, app) {
		t.Fatalf("a routine PUT from org A lifted org B's deprovisioning")
	}
	m, err := app.repo.GetMembershipByOrgUser(context.Background(), app.orgA.orgID, f.userID)
	if err != nil || m == nil {
		t.Fatalf("org A membership: %v", err)
	}
	if m.Status != domain.MembershipActive {
		t.Fatalf("org A's own membership status = %s, want active", m.Status)
	}
}

func TestScimDeactivation_RemovesOnlyThatOrgsGroups(t *testing.T) {
	app := newTestApp(t)
	f := seedCrossOrgUser(t, app, "loses-finance@x.com")

	patchActive(t, app, app.orgB, f.userID, false)

	f.assertAppAccess(t, app, f.clientB, false)
	names := f.groupNames(t, app)
	if slices.Contains(names, "finance") {
		t.Fatalf("org B's group name survived its deprovisioning: %v", names)
	}
	if !slices.Contains(names, "engineering") {
		t.Fatalf("org A's group was stripped by org B's deprovisioning: %v", names)
	}
	orgBGroups, err := app.repo.ListGroupsForUser(context.Background(), app.orgB.orgID, f.userID)
	if err != nil {
		t.Fatalf("ListGroupsForUser: %v", err)
	}
	if len(orgBGroups) != 0 {
		t.Fatalf("org B group rows survived deprovisioning: %v", orgBGroups)
	}
}

func TestScimDeactivation_OtherOrgKeepsAppAccessOnceReactivated(t *testing.T) {
	app := newTestApp(t)
	f := seedCrossOrgUser(t, app, "back-again@x.com")

	patchActive(t, app, app.orgB, f.userID, false)
	patchActive(t, app, app.orgB, f.userID, true)

	if f.suspended(t, app) {
		t.Fatalf("org B's own active:true should lift the suspension it imposed")
	}
	f.assertAppAccess(t, app, f.clientA, true)
	f.assertAppAccess(t, app, f.clientB, false)
}

func TestScimReactivation_WaitsForEveryDeprovisioningOrg(t *testing.T) {
	app := newTestApp(t)
	f := seedCrossOrgUser(t, app, "both-off@x.com")

	patchActive(t, app, app.orgA, f.userID, false)
	patchActive(t, app, app.orgB, f.userID, false)

	patchActive(t, app, app.orgA, f.userID, true)
	if !f.suspended(t, app) {
		t.Fatalf("org A's active:true lifted the suspension while org B still had the user deprovisioned")
	}

	patchActive(t, app, app.orgB, f.userID, true)
	if f.suspended(t, app) {
		t.Fatalf("account still suspended after every deprovisioning org reactivated it")
	}
}
