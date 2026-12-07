package ssosaml

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// TestValidateAssertion_RequiresBearerSubjectConfirmation pins the binding
// check that crewjam performs inside its SubjectConfirmations loop and thus
// skips entirely when the list is empty.
func TestValidateAssertion_RequiresBearerSubjectConfirmation(t *testing.T) {
	p := newPlugin(t)
	cfg := &SamlConnectionConfig{IdpEntityID: "https://idp.example/"}
	a := &saml.Assertion{
		ID:      "a-1",
		Issuer:  saml.Issuer{Value: cfg.IdpEntityID},
		Subject: &saml.Subject{NameID: &saml.NameID{Value: "alice@example.com"}},
	}
	if err := p.validateAssertion(a, cfg, "https://sp.example/acs", []string{"req-1"}); err == nil {
		t.Fatal("an assertion with no SubjectConfirmation was accepted")
	}
	a.Subject.SubjectConfirmations = []saml.SubjectConfirmation{{
		Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
		SubjectConfirmationData: &saml.SubjectConfirmationData{
			Recipient:    "https://sp.example/acs",
			InResponseTo: "req-1",
			NotOnOrAfter: time.Now().Add(time.Minute),
		},
	}}
	if err := p.validateAssertion(a, cfg, "https://sp.example/acs", []string{"req-1"}); err != nil {
		t.Fatalf("a correctly bound bearer confirmation was rejected: %v", err)
	}
	// A confirmation for another ACS or request must not pass either.
	a.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "https://other.example/acs"
	if err := p.validateAssertion(a, cfg, "https://sp.example/acs", []string{"req-1"}); err == nil {
		t.Fatal("a confirmation for another ACS was accepted")
	}
}

func TestAssertionValidUntil_UsesEarliestExpiry(t *testing.T) {
	cond := time.Now().Add(10 * time.Minute)
	scd := time.Now().Add(2 * time.Minute)
	a := &saml.Assertion{
		Conditions: &saml.Conditions{NotOnOrAfter: cond},
		Subject: &saml.Subject{SubjectConfirmations: []saml.SubjectConfirmation{{
			SubjectConfirmationData: &saml.SubjectConfirmationData{NotOnOrAfter: scd},
		}}},
	}
	if got := assertionValidUntil(a); !got.Equal(scd) {
		t.Fatalf("assertionValidUntil = %v, want the earlier SubjectConfirmationData expiry %v", got, scd)
	}
}

// TestResolveUniqueSLOConnection_RefusesAmbiguity pins the cross-tenant SLO
// fix: two active connections in different organisations naming the same IdP
// entity ID must not let the first one's cert decide the logout.
func TestResolveUniqueSLOConnection_RefusesAmbiguity(t *testing.T) {
	p := newPlugin(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := pemEncodeCert(selfSignedCert(t, key, "idp.example"))
	mk := func(orgID string) *domain.SsoConnection {
		cfg := SamlConnectionConfig{
			IdpEntityID: "https://idp.example/",
			IdpSsoURL:   "https://idp.example/sso",
			IdpX509Cert: cert,
		}
		raw, err := marshalSamlConfig(p.cfg.EncryptionKey, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return &domain.SsoConnection{
			ID: uuid.NewString(), OrganizationID: orgID, Kind: domain.ConnectionKindSamlSP,
			Status: domain.ConnectionStatusActive, Config: raw,
		}
	}
	if matches, reason := p.resolveSLOConnections([]*domain.SsoConnection{mk("org-a")}, "https://idp.example"); reason != "" || len(matches) != 1 {
		t.Fatalf("a single matching connection resolved to %d, reason %q", len(matches), reason)
	}
	if matches, reason := p.resolveSLOConnections([]*domain.SsoConnection{mk("org-a"), mk("org-b")}, "https://idp.example"); reason != "" || len(matches) != 2 {
		t.Fatalf("two matching connections resolved to %d, reason %q (want both candidates)", len(matches), reason)
	}
}

// TestSamlJitAppliesIdPDemotion pins the directory rule: leaving an IdP group
// must remove the org role on the next login. (Owners are the sole exception;
// the repository protects the last owner.) A promotion-only rule left stale
// admin access behind forever.
func TestSamlJitAppliesIdPDemotion(t *testing.T) {
	ctx := context.Background()
	r := memrepo.New()
	host := newFakeHost(r, "")
	p := &ssoSAMLPlugin{}
	now := time.Now().UTC()
	org, _ := r.CreateOrganization(ctx, domain.NewOrganization{ID: uuid.NewString(), Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now})
	u, _ := r.CreateUser(ctx, domain.NewUser{ID: uuid.NewString(), Email: "a@example.com", Role: "user", CreatedAt: now, UpdatedAt: now})
	if _, err := r.CreateMembership(ctx, domain.NewMembership{
		ID: uuid.NewString(), OrganizationID: org.ID, UserID: u.ID,
		Role: auth.RoleAdmin, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.upsertMembership(ctx, host, org.ID, u.ID, auth.RoleMember); err != nil {
		t.Fatal(err)
	}
	m, _ := r.GetMembershipByOrgUser(ctx, org.ID, u.ID)
	if m == nil || m.Role != auth.RoleMember {
		t.Fatalf("IdP group removal left role %v, want member", m.Role)
	}
}
