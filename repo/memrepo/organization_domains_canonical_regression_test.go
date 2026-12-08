package memrepo

import (
	"context"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/yautherr"
)

// TestCreateOrganizationDomain_CanonicalisesSpelling pins the write/read
// agreement that the audit found split: the handler/repo used to store
// lower(trim) while every lookup canonicalised via IDNA. A row created as
// "ACME.com." or "münchen.de" therefore verified but covered nothing, and
// two organisations could claim equivalent spellings separately.
func TestCreateOrganizationDomain_CanonicalisesSpelling(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC()
	for _, id := range []string{"org-a", "org-b"} {
		if _, err := r.CreateOrganization(ctx, domain.NewOrganization{
			ID: id, Name: id, Slug: id, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("seed org %s: %v", id, err)
		}
	}

	cases := []struct {
		in   string
		want string
	}{
		{"ACME.com.", "acme.com"},
		{"münchen.de", "xn--mnchen-3ya.de"},
	}
	for i, tc := range cases {
		d, err := r.CreateOrganizationDomain(ctx, domain.NewOrganizationDomain{
			ID:             "d" + string(rune('0'+i)),
			OrganizationID: "org-a",
			Domain:         tc.in,
			Status:         domain.DomainPending,
			CreatedAt:      now,
			UpdatedAt:      now,
		})
		if err != nil {
			t.Fatalf("create %q: %v", tc.in, err)
		}
		if d.Domain != tc.want {
			t.Fatalf("stored domain for %q = %q, want %q", tc.in, d.Domain, tc.want)
		}
		got, err := r.GetOrganizationDomainByDomain(ctx, tc.in)
		if err != nil || got == nil || got.ID != d.ID {
			t.Fatalf("lookup %q did not find the row stored as %q: got %+v err %v", tc.in, d.Domain, got, err)
		}
		// A second organisation cannot claim an equivalent spelling once the
		// first row is verified.
		if _, err := r.SetOrganizationDomainVerification(ctx, d.ID, domain.DomainVerified, &now, now); err != nil {
			t.Fatalf("verify %q: %v", tc.in, err)
		}
		if _, err := r.CreateOrganizationDomain(ctx, domain.NewOrganizationDomain{
			ID:             "other" + string(rune('0'+i)),
			OrganizationID: "org-b",
			Domain:         tc.want,
			Status:         domain.DomainPending,
			CreatedAt:      now,
			UpdatedAt:      now,
		}); err != yautherr.ErrConflict {
			t.Fatalf("equivalent claim %q returned %v, want ErrConflict", tc.want, err)
		}
	}
}
