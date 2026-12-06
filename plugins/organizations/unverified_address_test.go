package organizations

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
)

// Whoever registers someone else's address can sign in until the owner proves
// the mailbox, and a verify-link click keeps their memberships. An org they
// founded or joined in that window would keep its SSO connection and SCIM key
// pointed at the owner's account, so an account forms memberships only once
// its address is verified, or in an org whose verified domain covers it.

func unverifiedUser(email string) domain.User {
	now := time.Now().UTC()
	return domain.User{ID: uuid.NewString(), Email: email, Role: "user", CreatedAt: now, UpdatedAt: now}
}

func storeUser(t *testing.T, r repo.Repository, u domain.User) {
	t.Helper()
	if _, err := r.CreateUser(context.Background(), domain.NewUser{
		ID: u.ID, Email: u.Email, EmailVerified: u.EmailVerified, Role: u.Role, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}); err != nil {
		t.Fatal(err)
	}
}

func wantStatus(t *testing.T, res *http.Response, want int, what string) {
	t.Helper()
	defer res.Body.Close() //nolint:errcheck
	if res.StatusCode != want {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("%s: status=%d want %d body=%s", what, res.StatusCode, want, body)
	}
}

func TestCreateOrg_RefusedUntilTheAddressIsVerified(t *testing.T) {
	registrant := unverifiedUser("victim@corp.example")
	srv, r := newTestServer(t, registrant)

	res := doJSON(t, http.MethodPost, srv.URL+"/organizations", map[string]string{"name": "Squat", "slug": "squat"})
	wantStatus(t, res, http.StatusForbidden, "an unverified account founding an org")

	if ms, _ := r.ListMembershipsByUser(context.Background(), registrant.ID); len(ms) != 0 {
		t.Fatalf("a refused founding left memberships behind: %+v", ms)
	}
}

func TestAcceptInvitation_RefusedUntilTheAddressIsVerified(t *testing.T) {
	inviter := seededUser()
	inviter.EmailVerified = true
	srv, r := newTestServer(t, inviter)
	org := createOrgAs(t, srv.URL, "Other", "other")
	token := inviteAs(t, srv.URL, org.ID, "victim@corp.example")

	registrant := unverifiedUser("victim@corp.example")
	storeUser(t, r, registrant)
	asRegistrant := newTestServerWithSharedRepo(t, registrant, r)
	res := doJSON(t, http.MethodPost, asRegistrant.URL+"/invitations/accept", map[string]string{"token": token})
	wantStatus(t, res, http.StatusForbidden, "an unverified account accepting an invitation")

	if m, _ := r.GetMembershipByOrgUser(context.Background(), org.ID, registrant.ID); m != nil {
		t.Fatalf("a refused acceptance formed a membership: %+v", m)
	}

	owner := registrant
	owner.EmailVerified = true
	asOwner := newTestServerWithSharedRepo(t, owner, r)
	res = doJSON(t, http.MethodPost, asOwner.URL+"/invitations/accept", map[string]string{"token": token})
	wantStatus(t, res, http.StatusCreated, "the same invitation once the address is verified")
}

func TestAcceptInvitation_AnOrgThatOwnsTheDomainAdmitsAnUnverifiedAccount(t *testing.T) {
	inviter := seededUser()
	inviter.EmailVerified = true
	srv, r := newTestServer(t, inviter)
	org := createOrgAs(t, srv.URL, "Corp", "corp")
	seedVerifiedDomain(t, r, org.ID, "corp.example", domain.DomainVerified)
	token := inviteAs(t, srv.URL, org.ID, "newhire@corp.example")

	newHire := unverifiedUser("newhire@corp.example")
	storeUser(t, r, newHire)
	asNewHire := newTestServerWithSharedRepo(t, newHire, r)
	res := doJSON(t, http.MethodPost, asNewHire.URL+"/invitations/accept", map[string]string{"token": token})
	wantStatus(t, res, http.StatusCreated, "an invitation from the org that owns the address's domain")
}

func TestAddMember_UnverifiedAccountCannotBeEnrolledOutsideAVerifiedDomain(t *testing.T) {
	admin := seededUser()
	admin.EmailVerified = true
	srv, r := newTestServer(t, admin)
	org := createOrgAs(t, srv.URL, "Squat", "squat")
	hatched := newServerWithConfig(t, r, admin, Config{AllowDirectMemberEnrollment: true})

	registrant := unverifiedUser("victim@corp.example")
	storeUser(t, r, registrant)
	res := doJSON(t, http.MethodPost, hatched.URL+"/organizations/"+org.ID+"/members", map[string]string{"user_id": registrant.ID})
	wantStatus(t, res, http.StatusForbidden, "direct enrolment of an unverified account")

	verified := seedUser(t, r, "colleague@elsewhere.example")
	res = doJSON(t, http.MethodPost, hatched.URL+"/organizations/"+org.ID+"/members", map[string]string{"user_id": verified.ID})
	wantStatus(t, res, http.StatusCreated, "direct enrolment of a verified account under allow_direct_member_enrollment")
}

func TestTransferOwnership_RefusedToAnAccountWhoseAddressIsUnverified(t *testing.T) {
	founder := seededUser()
	founder.EmailVerified = true
	srv, r := newTestServer(t, founder)
	org := createOrgAs(t, srv.URL, "Squat", "squat")

	registrant := unverifiedUser("victim@corp.example")
	storeUser(t, r, registrant)
	now := time.Now().UTC()
	if _, err := r.CreateMembership(context.Background(), domain.NewMembership{
		ID: uuid.NewString(), OrganizationID: org.ID, UserID: registrant.ID, Role: auth.RoleAdmin,
		Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	res := doJSON(t, http.MethodPost, srv.URL+"/organizations/"+org.ID+"/transfer-ownership", map[string]string{"new_owner_user_id": registrant.ID})
	wantStatus(t, res, http.StatusForbidden, "handing ownership to an unverified account")

	m, _ := r.GetMembershipByOrgUser(context.Background(), org.ID, registrant.ID)
	if m == nil || m.Role == auth.RoleOwner {
		t.Fatalf("a refused transfer changed the target's membership: %+v", m)
	}
}

func inviteAs(t *testing.T, srvURL, orgID, email string) string {
	t.Helper()
	res := doJSON(t, http.MethodPost, srvURL+"/organizations/"+orgID+"/invitations", map[string]string{"email": email})
	if res.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("create invitation: status=%d body=%s", res.StatusCode, body)
	}
	var created createInvitationResponse
	decode(t, res, &created)
	return created.Token
}
