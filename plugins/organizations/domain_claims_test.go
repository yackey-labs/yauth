// A domain claim is an assertion until DNS proves it. An unproved claim must
// not lock the real owner of the domain out of claiming and verifying it.
package organizations

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/humaapi"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

func newDomainServerSharing(t *testing.T, user domain.User, r repo.Repository, resolver auth.DomainTXTResolver) *httptest.Server {
	t.Helper()
	host := newFakeHost(r)
	host.mw.AddResolver(&stubResolver{user: &domain.AuthUser{User: user}})
	mux := http.NewServeMux()
	New(Config{DomainTXTResolver: resolver}).(*orgsPlugin).Routes(host, mux, humaapi.New(mux), "")
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// domainTenant is one org with its own admin and server.
type domainTenant struct {
	orgID string
	srv   *httptest.Server
}

func newDomainTenant(t *testing.T, r repo.Repository, resolver auth.DomainTXTResolver, slug string) domainTenant {
	t.Helper()
	admin := seedIDORUser(t, r, slug+"-admin@"+slug+".test")
	orgID := seedOrgForIDOR(t, r, admin.ID, slug, slug)
	return domainTenant{orgID: orgID, srv: newDomainServerSharing(t, admin, r, resolver)}
}

func (d domainTenant) claim(t *testing.T, name string) (int, organizationDomainJSON) {
	t.Helper()
	res := doJSON(t, http.MethodPost, d.srv.URL+"/organizations/"+d.orgID+"/domains", map[string]any{"domain": name})
	var out organizationDomainJSON
	if res.StatusCode != http.StatusCreated {
		res.Body.Close()
		return res.StatusCode, out
	}
	decode(t, res, &out)
	return res.StatusCode, out
}

func (d domainTenant) verify(t *testing.T, domainID string) (int, string) {
	t.Helper()
	res := doJSON(t, http.MethodPost, d.srv.URL+"/organizations/"+d.orgID+"/domains/"+domainID+"/verify", nil)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestPendingDomainClaimDoesNotStopTheRealOwnerFromVerifying(t *testing.T) {
	r := memrepo.New()
	dns := &fakeDomainResolver{records: map[string][]string{}}
	squatter := newDomainTenant(t, r, dns, "squatter")
	owner := newDomainTenant(t, r, dns, "realowner")

	status, _ := squatter.claim(t, "victim.test")
	if status != http.StatusCreated {
		t.Fatalf("squatter claim = %d", status)
	}

	status, claim := owner.claim(t, "VICTIM.test")
	if status != http.StatusCreated {
		t.Fatalf("real owner's claim while another org's claim is pending = %d, want 201", status)
	}
	dns.records["_yauth-domain-verify.victim.test"] = []string{claim.VerificationToken}
	if status, body := owner.verify(t, claim.ID); status != http.StatusOK {
		t.Fatalf("real owner verify = %d; body=%s", status, body)
	}
	got, err := r.GetOrganizationDomainByID(t.Context(), claim.ID)
	if err != nil || got.Status != domain.DomainVerified {
		t.Fatalf("real owner's claim = %+v (err=%v), want verified", got, err)
	}

	covers, err := auth.VerifiedDomainCoversEmail(t.Context(), r, owner.orgID, "someone@victim.test")
	if err != nil || !covers {
		t.Fatalf("verified claim does not cover the domain's addresses (covers=%v err=%v)", covers, err)
	}
	covers, err = auth.VerifiedDomainCoversEmail(t.Context(), r, squatter.orgID, "someone@victim.test")
	if err != nil || covers {
		t.Fatalf("squatter's pending claim covers the domain (covers=%v err=%v)", covers, err)
	}
}

func TestVerifiedDomainClaimTakesTheDomain(t *testing.T) {
	r := memrepo.New()
	dns := &fakeDomainResolver{records: map[string][]string{}}
	first := newDomainTenant(t, r, dns, "first")
	second := newDomainTenant(t, r, dns, "second")
	third := newDomainTenant(t, r, dns, "third")

	_, early := first.claim(t, "shared.test")
	_, winner := second.claim(t, "shared.test")
	dns.records["_yauth-domain-verify.shared.test"] = []string{winner.VerificationToken, early.VerificationToken}
	if status, body := second.verify(t, winner.ID); status != http.StatusOK {
		t.Fatalf("winner verify = %d; body=%s", status, body)
	}

	if status, body := first.verify(t, early.ID); status != http.StatusConflict {
		t.Fatalf("verifying a domain another org already verified = %d, want 409; body=%s", status, body)
	}
	stale, err := r.GetOrganizationDomainByID(t.Context(), early.ID)
	if err != nil || stale.Status == domain.DomainVerified {
		t.Fatalf("losing claim = %+v (err=%v), must not be verified", stale, err)
	}

	if status, _ := third.claim(t, "shared.test"); status != http.StatusConflict {
		t.Fatalf("claiming a domain another org verified = %d, want 409", status)
	}
}

func TestAnOrgCannotHoldTwoLiveClaimsOnOneDomain(t *testing.T) {
	r := memrepo.New()
	dns := &fakeDomainResolver{records: map[string][]string{}}
	org := newDomainTenant(t, r, dns, "acme")

	if status, _ := org.claim(t, "acme-corp.test"); status != http.StatusCreated {
		t.Fatalf("first claim = %d", status)
	}
	if status, _ := org.claim(t, "Acme-Corp.test"); status != http.StatusConflict {
		t.Fatalf("second claim on the same domain by the same org = %d, want 409", status)
	}
}

func TestExpiredPendingDomainClaimCannotBeVerifiedAndCanBeReclaimed(t *testing.T) {
	r := memrepo.New()
	dns := &fakeDomainResolver{records: map[string][]string{}}
	org := newDomainTenant(t, r, dns, "slow")

	old := time.Now().UTC().Add(-pendingDomainClaimLifetime - time.Hour)
	stale, err := r.CreateOrganizationDomain(t.Context(), domain.NewOrganizationDomain{
		ID: uuid.NewString(), OrganizationID: org.orgID, Domain: "slow.test", Status: domain.DomainPending,
		VerificationToken: "yauth-verify=stale", DefaultRoleOnAutoJoin: auth.RoleMember,
		CreatedAt: old, UpdatedAt: old,
	})
	if err != nil {
		t.Fatalf("seed stale claim: %v", err)
	}
	dns.records["_yauth-domain-verify.slow.test"] = []string{stale.VerificationToken}

	if status, body := org.verify(t, stale.ID); status != http.StatusGone {
		t.Fatalf("verify an expired pending claim = %d, want 410; body=%s", status, body)
	}
	if got, err := r.GetOrganizationDomainByID(t.Context(), stale.ID); err == nil && got.Status == domain.DomainVerified {
		t.Fatal("expired claim was verified")
	}

	status, fresh := org.claim(t, "slow.test")
	if status != http.StatusCreated {
		t.Fatalf("re-claim after expiry = %d, want 201", status)
	}
	if fresh.ID == stale.ID || fresh.VerificationToken == stale.VerificationToken {
		t.Fatal("re-claim must issue a new claim with a fresh token")
	}
	rows, err := r.ListOrganizationDomainsByOrg(t.Context(), org.orgID)
	if err != nil || len(rows) != 1 || rows[0].ID != fresh.ID {
		t.Fatalf("after re-claim the org holds %v (err=%v), want only the fresh claim", rows, err)
	}
}

func TestVerifiedDomainThatLaterFailsACheckDoesNotExpire(t *testing.T) {
	r := memrepo.New()
	dns := &fakeDomainResolver{records: map[string][]string{}}
	org := newDomainTenant(t, r, dns, "longtime")

	old := time.Now().UTC().Add(-pendingDomainClaimLifetime - 24*time.Hour)
	claim, err := r.CreateOrganizationDomain(t.Context(), domain.NewOrganizationDomain{
		ID: uuid.NewString(), OrganizationID: org.orgID, Domain: "longtime.test", Status: domain.DomainPending,
		VerificationToken: "yauth-verify=longtime", AutoJoinOnSignup: true, DefaultRoleOnAutoJoin: auth.RoleViewer,
		CreatedAt: old, UpdatedAt: old,
	})
	if err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	if _, err := r.SetOrganizationDomainVerification(t.Context(), claim.ID, domain.DomainVerified, &old, old); err != nil {
		t.Fatalf("seed verification: %v", err)
	}

	dns.records["_yauth-domain-verify.longtime.test"] = []string{"something-else"}
	if status, body := org.verify(t, claim.ID); status != http.StatusOK {
		t.Fatalf("check after the TXT record changed = %d, want 200; body=%s", status, body)
	}
	if got, _ := r.GetOrganizationDomainByID(t.Context(), claim.ID); got == nil || got.Status != domain.DomainFailed {
		t.Fatalf("claim after a failed check = %+v, want failed", got)
	}

	dns.records["_yauth-domain-verify.longtime.test"] = []string{claim.VerificationToken}
	if status, body := org.verify(t, claim.ID); status != http.StatusOK {
		t.Fatalf("re-verifying a once-verified claim after restoring its TXT record = %d, want 200; body=%s", status, body)
	}
	got, err := r.GetOrganizationDomainByID(t.Context(), claim.ID)
	if err != nil || got.Status != domain.DomainVerified {
		t.Fatalf("claim after restoring its TXT record = %+v (err=%v), want verified", got, err)
	}
	if !got.AutoJoinOnSignup || got.DefaultRoleOnAutoJoin != auth.RoleViewer {
		t.Fatalf("auto-join settings lost: %+v", got)
	}

	if status, _ := org.claim(t, "longtime.test"); status != http.StatusConflict {
		t.Fatalf("claiming again over a once-verified claim = %d, want 409 (it must not be released as expired)", status)
	}
}

func TestVerifyingADomainAnotherOrgHoldsRecordsTheAttempt(t *testing.T) {
	r := memrepo.New()
	dns := &fakeDomainResolver{records: map[string][]string{}}
	first := newDomainTenant(t, r, dns, "early")
	second := newDomainTenant(t, r, dns, "winner")

	_, loser := first.claim(t, "contested.test")
	_, winner := second.claim(t, "contested.test")
	dns.records["_yauth-domain-verify.contested.test"] = []string{winner.VerificationToken, loser.VerificationToken}
	if status, body := second.verify(t, winner.ID); status != http.StatusOK {
		t.Fatalf("winner verify = %d; body=%s", status, body)
	}
	if status, _ := first.verify(t, loser.ID); status != http.StatusConflict {
		t.Fatalf("loser verify = %d, want 409", status)
	}
	got, err := r.GetOrganizationDomainByID(t.Context(), loser.ID)
	if err != nil || got.LastCheckedAt == nil {
		t.Fatalf("losing claim after a refused verify = %+v (err=%v), want last_checked_at set", got, err)
	}
	if got.Status != domain.DomainPending {
		t.Fatalf("losing claim status = %s, want it left pending", got.Status)
	}
	attempts := 0
	for _, row := range orgAuditRows(t, r) {
		if row.EventType == "organization.domain_verification_attempted" {
			attempts++
		}
	}
	if attempts != 2 {
		t.Fatalf("verification attempts audited = %d, want 2 (the winner's and the refused one)", attempts)
	}
}
