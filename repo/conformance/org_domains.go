package conformance

// Organization domain claims. A claim proves nothing until DNS verifies it, so
// any number of organizations may hold a pending claim on the same domain;
// only one may hold it verified, and that one is what a lookup by domain
// returns.

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

var orgDomainCases = []testCase{
	{name: "pending_claims_from_different_orgs_coexist", fn: testPendingClaimsFromDifferentOrgsCoexist},
	{name: "same_org_cannot_claim_a_domain_twice", fn: testSameOrgCannotClaimADomainTwice},
	{name: "concurrent_claims_by_one_org_leave_one_claim", fn: testConcurrentClaimsByOneOrgLeaveOneClaim},
	{name: "only_one_org_can_hold_a_domain_verified", fn: testOnlyOneOrgCanHoldADomainVerified},
	{name: "new_claim_refused_once_another_org_verified", fn: testNewClaimRefusedOnceAnotherOrgVerified},
	{name: "lookup_by_domain_prefers_the_verified_claim", fn: testLookupByDomainPrefersTheVerifiedClaim},
}

func mustClaimDomain(t *testing.T, r repo.Repository, id, orgID, name string, createdAt time.Time) domain.OrganizationDomain {
	t.Helper()
	d, err := r.CreateOrganizationDomain(ctx(), domain.NewOrganizationDomain{
		ID: id, OrganizationID: orgID, Domain: name, Status: domain.DomainPending,
		VerificationToken: "tok-" + id, DefaultRoleOnAutoJoin: "member",
		CreatedAt: createdAt, UpdatedAt: createdAt,
	})
	if err != nil {
		t.Fatalf("claim %s for %s: %v", name, orgID, err)
	}
	return d
}

func mustVerifyDomain(t *testing.T, r repo.Repository, id string) {
	t.Helper()
	now := nowUTC()
	if _, err := r.SetOrganizationDomainVerification(ctx(), id, domain.DomainVerified, &now, now); err != nil {
		t.Fatalf("verify %s: %v", id, err)
	}
}

func testPendingClaimsFromDifferentOrgsCoexist(t *testing.T, r repo.Repository) {
	mustClaimDomain(t, r, "d-a", "org-a", "shared.test", nowUTC())
	mustClaimDomain(t, r, "d-b", "org-b", "SHARED.test", nowUTC())
	for _, org := range []string{"org-a", "org-b"} {
		rows, err := r.ListOrganizationDomainsByOrg(ctx(), org)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s holds %d claims (err=%v), want 1", org, len(rows), err)
		}
	}
}

func testSameOrgCannotClaimADomainTwice(t *testing.T, r repo.Repository) {
	mustClaimDomain(t, r, "d-1", "org-a", "dup.test", nowUTC())
	_, err := r.CreateOrganizationDomain(ctx(), domain.NewOrganizationDomain{
		ID: "d-2", OrganizationID: "org-a", Domain: "Dup.Test", Status: domain.DomainPending,
		VerificationToken: "tok-2", DefaultRoleOnAutoJoin: "member",
	})
	if !errors.Is(err, yautherr.ErrConflict) {
		t.Fatalf("second claim by the same org: got %v, want ErrConflict", err)
	}
}

func testConcurrentClaimsByOneOrgLeaveOneClaim(t *testing.T, r repo.Repository) {
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			now := nowUTC()
			_, errs[i] = r.CreateOrganizationDomain(ctx(), domain.NewOrganizationDomain{
				ID: fmt.Sprintf("d-%d", i), OrganizationID: "org-a", Domain: "burst.test", Status: domain.DomainPending,
				VerificationToken: fmt.Sprintf("tok-%d", i), DefaultRoleOnAutoJoin: "member",
				CreatedAt: now, UpdatedAt: now,
			})
		}(i)
	}
	wg.Wait()

	created := 0
	for i, err := range errs {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, yautherr.ErrConflict):
			t.Errorf("claim %d: got %v, want nil or ErrConflict", i, err)
		}
	}
	rows, err := r.ListOrganizationDomainsByOrg(ctx(), "org-a")
	if err != nil {
		t.Fatalf("list claims: %v", err)
	}
	if created != 1 || len(rows) != 1 {
		t.Fatalf("%d concurrent claims by one org stored %d rows (%d reported created), want exactly 1", n, len(rows), created)
	}
}

func testOnlyOneOrgCanHoldADomainVerified(t *testing.T, r repo.Repository) {
	mustClaimDomain(t, r, "d-a", "org-a", "race.test", nowUTC())
	mustClaimDomain(t, r, "d-b", "org-b", "race.test", nowUTC())
	mustVerifyDomain(t, r, "d-b")

	now := nowUTC()
	_, err := r.SetOrganizationDomainVerification(ctx(), "d-a", domain.DomainVerified, &now, now)
	if !errors.Is(err, yautherr.ErrConflict) {
		t.Fatalf("verifying a second claim: got %v, want ErrConflict", err)
	}
	d, err := r.GetOrganizationDomainByID(ctx(), "d-a")
	if err != nil {
		t.Fatalf("get losing claim: %v", err)
	}
	if d.Status == domain.DomainVerified {
		t.Fatal("losing claim was stored as verified")
	}

	// Recording a failed attempt on the losing claim is still allowed.
	if _, err := r.SetOrganizationDomainVerification(ctx(), "d-a", domain.DomainFailed, nil, now); err != nil {
		t.Fatalf("recording a failed attempt on the losing claim: %v", err)
	}
}

func testNewClaimRefusedOnceAnotherOrgVerified(t *testing.T, r repo.Repository) {
	mustClaimDomain(t, r, "d-b", "org-b", "taken.test", nowUTC())
	mustVerifyDomain(t, r, "d-b")
	_, err := r.CreateOrganizationDomain(ctx(), domain.NewOrganizationDomain{
		ID: "d-c", OrganizationID: "org-c", Domain: "taken.test", Status: domain.DomainPending,
		VerificationToken: "tok-c", DefaultRoleOnAutoJoin: "member",
	})
	if !errors.Is(err, yautherr.ErrConflict) {
		t.Fatalf("claiming a domain another org verified: got %v, want ErrConflict", err)
	}
}

func testLookupByDomainPrefersTheVerifiedClaim(t *testing.T, r repo.Repository) {
	earlier := nowUTC().Add(-time.Hour)
	mustClaimDomain(t, r, "d-a", "org-a", "lookup.test", earlier)
	mustClaimDomain(t, r, "d-b", "org-b", "lookup.test", nowUTC())

	d, err := r.GetOrganizationDomainByDomain(ctx(), "Lookup.Test")
	if err != nil {
		t.Fatalf("lookup with only pending claims: %v", err)
	}
	if d.ID != "d-a" {
		t.Fatalf("with only pending claims the oldest is returned; got %s", d.ID)
	}

	mustVerifyDomain(t, r, "d-b")
	d, err = r.GetOrganizationDomainByDomain(ctx(), "lookup.test")
	if err != nil {
		t.Fatalf("lookup after verification: %v", err)
	}
	if d.ID != "d-b" || d.Status != domain.DomainVerified {
		t.Fatalf("lookup returned %s (%s), want the verified claim d-b", d.ID, d.Status)
	}
}
