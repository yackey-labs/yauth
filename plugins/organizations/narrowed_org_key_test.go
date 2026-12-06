// An org API key carries a role AND an optional permission list. Every org
// route must honour the list: a key an operator narrowed to members:view is a
// read-only key, whatever role is stamped on it.
package organizations

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// orgFixture is one organization with something on every org surface, so a
// route under test always has a real target to act on.
type orgFixture struct {
	repo         repo.Repository
	owner        domain.User
	member       domain.User
	orgID        string
	groupID      string
	domainID     string
	invitationID string
	wideKeyID    string
}

func seedOrgFixture(t *testing.T) orgFixture {
	t.Helper()
	ctx := t.Context()
	r := memrepo.New()
	now := time.Now().UTC()
	f := orgFixture{repo: r}
	f.owner = seedIDORUser(t, r, "owner-"+uuid.NewString()[:8]+"@acme.test")
	f.member = seedIDORUser(t, r, "member-"+uuid.NewString()[:8]+"@acme.test")
	f.orgID = seedOrgForIDOR(t, r, f.owner.ID, "Acme", "acme-"+uuid.NewString()[:8])
	seedMember(t, r, f.orgID, f.member.ID, auth.RoleMember)

	g, err := r.CreateGroup(ctx, domain.NewGroup{
		ID: uuid.NewString(), OrganizationID: f.orgID, Name: "eng", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("seed group: %v", err)
	}
	f.groupID = g.ID
	if err := r.AddGroupMember(ctx, g.ID, f.member.ID, now); err != nil {
		t.Fatalf("seed group member: %v", err)
	}

	d, err := r.CreateOrganizationDomain(ctx, domain.NewOrganizationDomain{
		ID: uuid.NewString(), OrganizationID: f.orgID, Domain: "acme-" + uuid.NewString()[:8] + ".test",
		Status: domain.DomainPending, VerificationToken: "tok", DefaultRoleOnAutoJoin: auth.RoleMember,
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("seed domain: %v", err)
	}
	f.domainID = d.ID

	inv, err := r.CreateInvitation(ctx, domain.NewInvitation{
		ID: uuid.NewString(), OrganizationID: f.orgID, Email: "invitee@acme.test", Role: auth.RoleMember,
		TokenHash: uuid.NewString(), InvitedByUserID: f.owner.ID, ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("seed invitation: %v", err)
	}
	f.invitationID = inv.ID

	f.wideKeyID = seedOrgKey(t, r, f.orgID, f.owner.ID, auth.RoleAdmin, nil)
	return f
}

// seedOrgKey stores an org API key row and returns its id.
func seedOrgKey(t *testing.T, r repo.Repository, orgID, creatorID, role string, permissions []string) string {
	t.Helper()
	id := uuid.NewString()
	org := orgID
	var rolePtr *string
	if role != "" {
		rolePtr = &role
	}
	if err := r.CreateAPIKey(t.Context(), domain.NewAPIKey{
		ID: id, OrganizationID: &org, KeyPrefix: "pfx" + id[:6], KeyHash: uuid.NewString(),
		Name: "seeded", Scopes: encodePermissions(permissions), Role: rolePtr,
		CreatedAt: time.Now().UTC(), CreatedByUserID: creatorID,
	}); err != nil {
		t.Fatalf("seed api key: %v", err)
	}
	return id
}

// orgKeyCaller is what the apikey resolver produces for an org-scoped key.
func orgKeyCaller(f orgFixture, role string, permissions []string) *domain.AuthUser {
	p := domain.NewServiceAccountPrincipal(f.orgID, uuid.NewString(), f.owner.ID)
	if role != "" {
		r := role
		p.Role = &r
	}
	p.Scopes = permissions
	return &domain.AuthUser{User: f.owner, Method: domain.AuthMethodServiceAccount, Principal: p}
}

type orgRouteCall struct {
	name   string
	method string
	path   func(f orgFixture) string
	body   func(f orgFixture) any
}

func (c orgRouteCall) do(t *testing.T, base string, f orgFixture) (int, string) {
	t.Helper()
	var body any
	if c.body != nil {
		body = c.body(f)
	}
	res := doJSON(t, c.method, base+c.path(f), body)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func orgPath(suffix string) func(f orgFixture) string {
	return func(f orgFixture) string { return "/organizations/" + f.orgID + suffix }
}

// orgWriteRoutes is every org route that changes the organization, its
// members, its trust settings or its credentials.
var orgWriteRoutes = []orgRouteCall{
	{name: "update organization", method: http.MethodPatch, path: orgPath(""),
		body: func(orgFixture) any { return map[string]any{"name": "Renamed"} }},
	{name: "add member", method: http.MethodPost, path: orgPath("/members"),
		body: func(f orgFixture) any { return map[string]any{"user_id": f.member.ID} }},
	{name: "create invitation", method: http.MethodPost, path: orgPath("/invitations"),
		body: func(orgFixture) any { return map[string]any{"email": "new@acme.test"} }},
	{name: "list invitations", method: http.MethodGet, path: orgPath("/invitations")},
	{name: "delete invitation", method: http.MethodDelete,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/invitations/" + f.invitationID }},
	{name: "change member role", method: http.MethodPost,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/members/" + f.member.ID + "/role" },
		body: func(orgFixture) any { return map[string]any{"role": auth.RoleViewer} }},
	{name: "remove member", method: http.MethodDelete,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/members/" + f.member.ID }},
	{name: "edit policy", method: http.MethodPatch, path: orgPath("/policy"),
		body: func(orgFixture) any { return map[string]any{"mfa_required": true} }},
	{name: "claim domain", method: http.MethodPost, path: orgPath("/domains"),
		body: func(orgFixture) any { return map[string]any{"domain": "other-" + uuid.NewString()[:8] + ".test"} }},
	{name: "list domains", method: http.MethodGet, path: orgPath("/domains")},
	{name: "verify domain", method: http.MethodPost,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/domains/" + f.domainID + "/verify" }},
	{name: "edit domain", method: http.MethodPatch,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/domains/" + f.domainID },
		body: func(orgFixture) any { return map[string]any{"auto_join_on_signup": true} }},
	{name: "release domain", method: http.MethodDelete,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/domains/" + f.domainID }},
	{name: "create group", method: http.MethodPost, path: orgPath("/groups"),
		body: func(orgFixture) any { return map[string]any{"name": "ops", "description": nil, "external_id": nil} }},
	{name: "edit group", method: http.MethodPatch,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/groups/" + f.groupID },
		body: func(orgFixture) any { return map[string]any{"name": "eng2", "description": nil, "external_id": nil} }},
	{name: "delete group", method: http.MethodDelete,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/groups/" + f.groupID }},
	{name: "add group member", method: http.MethodPost,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/groups/" + f.groupID + "/members" },
		body: func(f orgFixture) any { return map[string]any{"user_id": f.owner.ID} }},
	{name: "remove group member", method: http.MethodDelete,
		path: func(f orgFixture) string {
			return "/organizations/" + f.orgID + "/groups/" + f.groupID + "/members/" + f.member.ID
		}},
	{name: "mint api key", method: http.MethodPost, path: orgPath("/api-keys"),
		body: func(orgFixture) any { return map[string]any{"name": "k", "role": auth.RoleViewer} }},
	{name: "list api keys", method: http.MethodGet, path: orgPath("/api-keys")},
	{name: "revoke api key", method: http.MethodDelete,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/api-keys/" + f.wideKeyID }},
	{name: "rotate api key", method: http.MethodPost,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/api-keys/" + f.wideKeyID + "/rotate" }},
	{name: "read api key usage", method: http.MethodGet,
		path: func(f orgFixture) string { return "/organizations/" + f.orgID + "/api-keys/" + f.wideKeyID + "/usage" }},
}

func TestNarrowedOrgKeyIsRefusedOnEveryOrgWrite(t *testing.T) {
	for _, c := range orgWriteRoutes {
		t.Run(c.name, func(t *testing.T) {
			f := seedOrgFixture(t)
			srv := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:view"}), f.repo)
			status, body := c.do(t, srv.URL, f)
			if status != http.StatusForbidden {
				t.Fatalf("an admin key narrowed to members:view got %d on %s, want 403; body=%s", status, c.name, body)
			}
		})
	}
}

func TestUnnarrowedAdminOrgKeyStillReachesEveryOrgWrite(t *testing.T) {
	for _, c := range orgWriteRoutes {
		t.Run(c.name, func(t *testing.T) {
			f := seedOrgFixture(t)
			srv := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, nil), f.repo)
			status, body := c.do(t, srv.URL, f)
			if status == http.StatusForbidden || status == http.StatusUnauthorized || status >= 500 {
				t.Fatalf("an unnarrowed admin key got %d on %s; body=%s", status, c.name, body)
			}
		})
	}
}

func TestNarrowedOrgKeyReadsOnlyWhatItsPermissionsCover(t *testing.T) {
	f := seedOrgFixture(t)
	viewer := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:view"}), f.repo)
	for _, path := range []string{"/members", "/groups", "/groups/" + f.groupID, "/groups/" + f.groupID + "/members"} {
		res := doJSON(t, http.MethodGet, viewer.URL+"/organizations/"+f.orgID+path, nil)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Errorf("members:view key GET %s = %d, want 200", path, res.StatusCode)
		}
	}

	billing := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"billing:view"}), f.repo)
	for _, path := range []string{"/members", "/groups", "/policy"} {
		res := doJSON(t, http.MethodGet, billing.URL+"/organizations/"+f.orgID+path, nil)
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("billing:view key GET %s = %d, want 403", path, res.StatusCode)
		}
	}
}

func TestNarrowedOrgKeyCanOnlyMintKeysThatFitInsideItsOwnPermissions(t *testing.T) {
	f := seedOrgFixture(t)
	srv := newTestServerWithSharedRepoAndPrincipal(t,
		orgKeyCaller(f, auth.RoleAdmin, []string{"members:view", "settings:write"}), f.repo)

	wider := []map[string]any{
		{"name": "full admin", "role": auth.RoleAdmin},
		{"name": "member role", "role": auth.RoleMember},
		{"name": "listed wider", "role": auth.RoleAdmin, "permissions": []string{"members:remove"}},
		{"name": "custom role listing a built-in", "role": "deployer", "permissions": []string{"members:invite"}},
	}
	for _, body := range wider {
		res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+f.orgID+"/api-keys", body)
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("minting %q from a narrowed key = %d, want 403", body["name"], res.StatusCode)
		}
	}

	fits := map[string]any{"name": "fits", "role": auth.RoleAdmin, "permissions": []string{"members:view"}}
	res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+f.orgID+"/api-keys", fits)
	var created createOrgAPIKeyResponse
	if res.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		t.Fatalf("minting a key inside the caller's permissions = %d, want 201; body=%s", res.StatusCode, b)
	}
	decode(t, res, &created)
	if got := created.APIKey.Permissions; len(got) != 1 || got[0] != "members:view" {
		t.Fatalf("minted permissions = %v, want [members:view]", got)
	}
}

func TestNarrowedOrgKeyCannotRotateOrRevokeAWiderKey(t *testing.T) {
	f := seedOrgFixture(t)
	srv := newTestServerWithSharedRepoAndPrincipal(t,
		orgKeyCaller(f, auth.RoleAdmin, []string{"members:view", "settings:write"}), f.repo)

	res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+f.orgID+"/api-keys/"+f.wideKeyID+"/rotate", nil)
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("rotating a full admin key from a narrowed key = %d, want 403; body=%s", res.StatusCode, b)
	}
	var leaked struct {
		Secret string `json:"secret"`
	}
	if json.Unmarshal(b, &leaked) == nil && leaked.Secret != "" {
		t.Fatal("rotation handed a narrowed key the secret of a wider one")
	}

	res = doJSON(t, http.MethodDelete, srv.URL+"/organizations/"+f.orgID+"/api-keys/"+f.wideKeyID, nil)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("revoking a full admin key from a narrowed key = %d, want 403", res.StatusCode)
	}

	narrowKey := seedOrgKey(t, f.repo, f.orgID, f.owner.ID, auth.RoleAdmin, []string{"members:view"})
	res = doJSON(t, http.MethodPost, srv.URL+"/organizations/"+f.orgID+"/api-keys/"+narrowKey+"/rotate", nil)
	res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		t.Fatalf("rotating a key that fits inside the caller = %d, want success", res.StatusCode)
	}
}

func TestPermissionsRouteReportsANarrowedKeysEffectivePermissions(t *testing.T) {
	f := seedOrgFixture(t)
	srv := newTestServerWithSharedRepoAndPrincipal(t, orgKeyCaller(f, auth.RoleAdmin, []string{"members:view"}), f.repo)
	res := doJSON(t, http.MethodGet, srv.URL+"/organizations/"+f.orgID+"/permissions", nil)
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		t.Fatalf("GET permissions = %d", res.StatusCode)
	}
	var got listPermissionsResponse
	decode(t, res, &got)
	if len(got.Permissions) != 1 || got.Permissions[0] != "members:view" {
		t.Fatalf("permissions = %v, want [members:view]", got.Permissions)
	}
}
