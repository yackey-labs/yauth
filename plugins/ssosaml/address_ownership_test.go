package ssosaml

// An org-owned connection points at an IdP its org admin chose, and any
// signed-up user can be that admin. Its assertion about an address is only
// proof of ownership when the org has DNS-verified the address's domain.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/yautherr"
)

// verifyFixtureDomain gives the fixture org a DNS-verified claim on the
// domain of the address the fixture IdP asserts, so the fixture connection is
// one that may provision and adopt accounts at that address.
func verifyFixtureDomain(t *testing.T, f *e2eFixture) {
	t.Helper()
	now := time.Now().UTC()
	if _, err := f.repo.CreateOrganizationDomain(context.Background(), domain.NewOrganizationDomain{
		ID: uuid.NewString(), OrganizationID: f.org.ID, Domain: "example.com",
		Status: domain.DomainVerified, VerificationToken: "tok",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed verified domain: %v", err)
	}
}

// selfServiceOrg is an organization any signed-up user could create, with a
// JIT-provisioning SAML connection to an IdP they run, and no verified domain.
func selfServiceOrg(t *testing.T, f *e2eFixture, allowAdoption bool) (domain.Organization, domain.SsoConnection, *fakeIDP) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	org, err := f.repo.CreateOrganization(ctx, domain.NewOrganization{ID: uuid.NewString(), Name: "Self", Slug: "self", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	idp := newFakeIDP(t)
	idp.entityID = "https://self-service-idp.example/"
	idp.idp.MetadataURL = mustParseURL(idp.entityID)
	cfg := SamlConnectionConfig{
		IdpEntityID: idp.entityID, IdpSsoURL: idp.srv.URL + "/sso", IdpX509Cert: idp.certPEM,
		AssertionSignedRequired: true, ResponseSignedRequired: true, IdpInitiatedSsoAllowed: true,
		AllowAccountAdoption: allowAdoption,
		AttributeMappings:    AttributeMappings{Email: "urn:oid:0.9.2342.19200300.100.1.3", ExternalID: DefaultExternalIDFromNameID},
	}
	raw, err := marshalSamlConfig(f.plugin.cfg.EncryptionKey, cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := f.repo.CreateSsoConnection(ctx, domain.NewSsoConnection{
		ID: uuid.NewString(), OrganizationID: org.ID, Kind: domain.ConnectionKindSamlSP, Name: "Self",
		Status: domain.ConnectionStatusActive, Config: raw, JitProvisioningEnabled: true,
		DefaultRoleOnJit: auth.RoleMember, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sp, err := buildServiceProvider(&cfg, f.srv.URL, conn.ID)
	if err != nil {
		t.Fatal(err)
	}
	idp.sp, idp.registeredSP = sp, sp.Metadata()
	return org, conn, idp
}

func idpInitiatedACS(t *testing.T, f *e2eFixture, idp *fakeIDP, connID string) *http.Response {
	t.Helper()
	b64, _ := idp.signedResponseFor(t, idp.sp, "", "")
	res, err := newNoRedirectClient().PostForm(f.srv.URL+"/sso/saml/acs", url.Values{"SAMLResponse": {b64}, "RelayState": {"cid:" + connID}})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res
}

type squat struct {
	user        domain.User
	sessionHash string
}

// registerSquat leaves the state of someone who registered the asserted
// address with a password, never verified it, signed in and added a passkey.
func registerSquat(t *testing.T, f *e2eFixture) squat {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	u, err := f.repo.CreateUser(ctx, domain.NewUser{ID: uuid.NewString(), Email: theAssertedEmail, Role: "user", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("squatter-chosen-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.repo.UpsertPassword(ctx, domain.NewPassword{UserID: u.ID, PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.CreateSession(ctx, domain.NewSession{ID: uuid.NewString(), UserID: u.ID, TokenHash: "squatter-session", ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.CreatePasskey(ctx, domain.NewWebauthnCredential{ID: uuid.NewString(), UserID: u.ID, Name: "squatter", Credential: []byte(`{}`), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	return squat{user: u, sessionHash: "squatter-session"}
}

func TestSamlACS_OrgWithoutVerifiedDomainCannotCreateAnAccountForTheAddress(t *testing.T) {
	f := newE2E(t)
	_, conn, idp := selfServiceOrg(t, f, false)

	res := idpInitiatedACS(t, f, idp, conn.ID)

	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("ACS status = %d; want 403", res.StatusCode)
	}
	if n := accountsHolding(t, f, theAssertedEmail); n != 0 {
		t.Fatalf("an org that has not verified example.com created %d account(s) for %s", n, theAssertedEmail)
	}
}

func TestSamlACS_OrgWithVerifiedDomainCreatesAVerifiedAccount(t *testing.T) {
	f := newE2E(t) // the fixture org has verified example.com

	res := driveACS(t, f)
	_ = res.Body.Close()

	if res.StatusCode != http.StatusFound {
		t.Fatalf("ACS status = %d; want 302", res.StatusCode)
	}
	u, err := f.repo.GetUserByEmail(context.Background(), theAssertedEmail)
	if err != nil || u == nil || !u.EmailVerified {
		t.Fatalf("want a verified account for %s; got %+v err=%v", theAssertedEmail, u, err)
	}
}

func TestSamlACS_AdoptingAnUnverifiedAccountRemovesWhatTheSquatterSetUp(t *testing.T) {
	f := newE2E(t)
	setAdoption(t, f, true)
	sq := registerSquat(t, f)
	ctx := context.Background()

	res := driveACS(t, f)
	_ = res.Body.Close()

	if res.StatusCode != http.StatusFound {
		t.Fatalf("ACS status = %d; want 302 (the address owner is let in)", res.StatusCode)
	}
	u, _ := f.repo.GetUserByID(ctx, sq.user.ID)
	if u == nil || !u.EmailVerified {
		t.Fatalf("adopted account must be marked verified; got %+v", u)
	}
	if _, err := f.repo.GetPasswordByUserID(ctx, sq.user.ID); !errors.Is(err, yautherr.ErrNotFound) {
		t.Errorf("the squatter's password survived adoption (err=%v)", err)
	}
	if s, _ := f.repo.GetSessionByTokenHash(ctx, sq.sessionHash); s != nil {
		t.Errorf("the squatter's session survived adoption")
	}
	if pks, _ := f.repo.GetPasskeysByUserID(ctx, sq.user.ID); len(pks) != 0 {
		t.Errorf("the squatter's passkey survived adoption")
	}
	if sessionCountFor(t, f, sq.user.ID) != 1 {
		t.Errorf("want exactly the owner's new session on the account")
	}
}

func TestSamlACS_OrgWithoutVerifiedDomainCannotAdoptAnUnverifiedMember(t *testing.T) {
	f := newE2E(t)
	org, conn, idp := selfServiceOrg(t, f, true)
	sq := registerSquat(t, f)
	joinOrg(t, f, org.ID, sq.user.ID)
	ctx := context.Background()

	res := idpInitiatedACS(t, f, idp, conn.ID)

	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("ACS status = %d; want 403", res.StatusCode)
	}
	if exts, _ := f.repo.ListExternalIdentitiesByUser(ctx, sq.user.ID); len(exts) != 0 {
		t.Fatalf("the account was linked to an IdP that cannot vouch for its address")
	}
	if u, _ := f.repo.GetUserByID(ctx, sq.user.ID); u == nil || u.EmailVerified {
		t.Fatalf("the account must stay unverified; got %+v", u)
	}
}

func TestSamlACS_OrgWithoutVerifiedDomainStillAdoptsAVerifiedMember(t *testing.T) {
	f := newE2E(t)
	org, conn, idp := selfServiceOrg(t, f, true)
	member := seedVictim(t, f)
	joinOrg(t, f, org.ID, member.ID)

	res := idpInitiatedACS(t, f, idp, conn.ID)

	if res.StatusCode != http.StatusFound {
		t.Fatalf("ACS status = %d; want 302 for a verified member of the connection's org", res.StatusCode)
	}
	if exts, _ := f.repo.ListExternalIdentitiesByUser(context.Background(), member.ID); len(exts) != 1 {
		t.Fatalf("want the member's account linked once; got %d links", len(exts))
	}
}
