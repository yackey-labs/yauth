package auth

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

func i64ptr(v int64) *int64 { return &v }

// TestParsePHC_RejectsExcessiveArgon2Work pins the missing upper bound on
// Argon2's time cost. parsePHC bounded m/salt/tag but accepted t=2^32-1,
// after which one VerifyPassword ran for years of CPU. The product bound
// also keeps a 2 GiB/t=1 import working.
func TestParsePHC_RejectsExcessiveArgon2Work(t *testing.T) {
	salt := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	tag := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	tooMuch := "$argon2id$v=19$m=65536,t=4294967295,p=4$" + salt + "$" + tag
	if _, _, _, err := parsePHC(tooMuch); err == nil {
		t.Fatal("parsePHC accepted t=2^32-1; Argon2 work has no upper bound")
	}
	// A generous real import (t=10 at 64 MiB) still verifies.
	ok := "$argon2id$v=19$m=65536,t=10,p=4$" + salt + "$" + tag
	if _, _, _, err := parsePHC(ok); err != nil {
		t.Fatalf("parsePHC rejected a reasonable imported hash: %v", err)
	}
	// Salt/tag allocations are bounded too.
	bigSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 2048))
	big := "$argon2id$v=19$m=65536,t=1,p=4$" + bigSalt + "$" + tag
	if _, _, _, err := parsePHC(big); err == nil {
		t.Fatal("parsePHC accepted an unbounded salt")
	}
}

// TestPolicyMerge_ClampsOverflowingDurations pins the duration overflow:
// PATCH accepted seconds above MaxInt64/1e9, which wrapped negative and
// disabled ClampSessionTTL/IdleExceeded, or wrapped to milliseconds.
func TestPolicyMerge_ClampsOverflowingDurations(t *testing.T) {
	enf := NewPolicyEnforcer(&domain.OrganizationPolicy{
		MaxSessionDurationSecs: i64ptr(9223372037),
		IdleTimeoutSecs:        i64ptr(9223372037),
		MfaGracePeriodDays:     106752,
	}, GlobalPolicyDefaults{})
	eff := enf.Effective()
	if eff.MaxSessionDuration < 0 {
		t.Fatalf("max session duration wrapped negative: %v", eff.MaxSessionDuration)
	}
	if eff.IdleTimeout < 0 {
		t.Fatalf("idle timeout wrapped negative: %v", eff.IdleTimeout)
	}
	if eff.MfaGracePeriod < 0 {
		t.Fatalf("MFA grace wrapped negative: %v", eff.MfaGracePeriod)
	}
	if got := enf.ClampSessionTTL(time.Hour); got != time.Hour {
		t.Fatalf("ClampSessionTTL with a clamped positive cap = %v, want the requested hour", got)
	}
	if eff.IdleTimeout <= 0 {
		t.Fatal("clamped idle timeout must stay positive, not disable enforcement")
	}
}

// TestRoleAtLeast_ImpliesPermissionCoverage pins the lattice property: a role
// gate must not admit a principal its own permission gate would deny. The one
// violation was admin >= billing_admin while admin lacks billing:update/cancel.
func TestRoleAtLeast_ImpliesPermissionCoverage(t *testing.T) {
	roles := BuiltinRoles
	for _, a := range roles {
		for _, b := range roles {
			if !RoleAtLeast(a, b) {
				continue
			}
			for p := range DefaultPermissions(b) {
				if !DefaultPermissions(a).Has(p) {
					t.Errorf("RoleAtLeast(%q,%q) but catalogue(%q) is missing %q", a, b, a, p)
				}
			}
		}
	}
}

func TestRolePromotion_NeverDemotes(t *testing.T) {
	cases := []struct {
		current, next string
		want          bool
	}{
		{RoleMember, RoleAdmin, true},
		{RoleAdmin, RoleMember, false},
		{RoleAdmin, RoleBillingAdmin, false},
		{RoleBillingAdmin, RoleAdmin, false},
		{"", RoleMember, true},
		{RoleMember, RoleOwner, true},
		{RoleOwner, RoleAdmin, false},
	}
	for _, tc := range cases {
		if got := RolePromotion(tc.current, tc.next); got != tc.want {
			t.Errorf("RolePromotion(%q,%q) = %v, want %v", tc.current, tc.next, got, tc.want)
		}
	}
}

func TestValidators_BlankEntryDoesNotMaskLaterInvalid(t *testing.T) {
	if got := ValidateCIDRStrings([]string{"", "not-a-cidr"}); got != "not-a-cidr" {
		t.Fatalf("ValidateCIDRStrings masked a later invalid entry: got %q", got)
	}
	if got := ValidateAuthMethods([]string{"", "telepathy"}); got != "telepathy" {
		t.Fatalf("ValidateAuthMethods masked a later invalid entry: got %q", got)
	}
	enf := NewPolicyEnforcer(&domain.OrganizationPolicy{IPAllowlist: []string{""}}, GlobalPolicyDefaults{})
	if enf.CheckIPAllowlist("8.8.8.8") {
		t.Fatal("an all-blank allowlist must fail closed, not mean no restriction")
	}
}

// notFoundOnDelete is the minimal repo surface pruneOldestSessions needs. It
// models the concurrent-pruner race: the row is already gone when delete runs.
type notFoundOnDelete struct {
	repo.SessionRepository
	rows []*domain.Session
}

func (r *notFoundOnDelete) ListSessions(context.Context, domain.ListSessionsFilters) ([]*domain.Session, int64, error) {
	return r.rows, int64(len(r.rows)), nil
}

func (r *notFoundOnDelete) DeleteSessionByID(context.Context, string) error {
	return yautherr.ErrNotFound
}

func TestPruneOldestSessions_ToleratesConcurrentDelete(t *testing.T) {
	now := time.Now().UTC()
	r := &notFoundOnDelete{rows: []*domain.Session{
		{ID: "1", CreatedAt: now.Add(-3 * time.Hour)},
		{ID: "2", CreatedAt: now.Add(-2 * time.Hour)},
		{ID: "3", CreatedAt: now.Add(-time.Hour)},
	}}
	if err := pruneOldestSessions(context.Background(), r, "u", 1); err != nil {
		t.Fatalf("a row already deleted by another pruner must not fail the prune: %v", err)
	}
}
