package organizations

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
)

// TestOrgAdminCannotSelfEscalateToBillingAdmin pins the self-target guard.
// An admin lacks billing:update/billing:cancel, so changing its OWN role to
// billing_admin used to award permissions it did not hold. Assigning the
// same role to someone else remains the documented delegation model.
func TestOrgAdminCannotSelfEscalateToBillingAdmin(t *testing.T) {
	f := seedOrgFixture(t)
	admin := seedIDORUser(t, f.repo, "admin-"+uuid.NewString()[:8]+"@acme.test")
	seedMember(t, f.repo, f.orgID, admin.ID, auth.RoleAdmin)
	srv := newServerFor(t, admin, f.repo)
	base := "/organizations/" + f.orgID

	status, body := callStatus(t, http.MethodPost, srv.URL+base+"/members/"+admin.ID+"/role",
		map[string]any{"role": auth.RoleBillingAdmin})
	if status != http.StatusForbidden {
		t.Fatalf("admin self-assigning billing_admin = %d, want 403; body=%s", status, body)
	}
	m, _ := f.repo.GetMembershipByOrgUser(t.Context(), f.orgID, admin.ID)
	if m == nil || m.Role != auth.RoleAdmin {
		t.Fatalf("caller's role changed after a refused self-escalation: %+v", m)
	}
}
