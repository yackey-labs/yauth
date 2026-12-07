package auth

import (
	"context"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// TestVerifiedDomainCoversEmail_CanonicalSpellings pins the end-to-end
// property the audit found broken: the create/verify path and the email
// lookup path must agree on the canonical domain. Before the write path was
// canonicalised, a row verified as "acme.com." or "münchen.de" covered no
// address at all.
func TestVerifiedDomainCoversEmail_CanonicalSpellings(t *testing.T) {
	ctx := context.Background()
	r := memrepo.New()
	now := time.Now().UTC()
	for _, id := range []string{"org-a", "org-b"} {
		if _, err := r.CreateOrganization(ctx, domain.NewOrganization{
			ID: id, Name: id, Slug: id, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		id       string
		spelling string
		covers   []string
	}{
		{"d1", "ACME.com.", []string{"alice@acme.com", "alice@ACME.COM."}},
		{"d2", "münchen.de", []string{"alice@münchen.de", "alice@xn--mnchen-3ya.de"}},
	}
	for _, tc := range cases {
		d, err := r.CreateOrganizationDomain(ctx, domain.NewOrganizationDomain{
			ID: tc.id, OrganizationID: "org-a", Domain: tc.spelling,
			Status: domain.DomainPending, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			t.Fatalf("create %q: %v", tc.spelling, err)
		}
		if _, err := r.SetOrganizationDomainVerification(ctx, d.ID, domain.DomainVerified, &now, now); err != nil {
			t.Fatalf("verify %q: %v", tc.spelling, err)
		}
		for _, email := range tc.covers {
			ok, err := VerifiedDomainCoversEmail(ctx, r, "org-a", email)
			if err != nil || !ok {
				t.Errorf("verified %q does not cover %q (ok=%v err=%v)", tc.spelling, email, ok, err)
			}
			if other, err := VerifiedDomainCoversEmail(ctx, r, "org-b", email); err != nil || other {
				t.Errorf("org-b must not cover %q (ok=%v err=%v)", email, other, err)
			}
		}
	}
}
