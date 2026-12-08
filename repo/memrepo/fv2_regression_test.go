package memrepo

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/yautherr"
)

// TestListUsers_OrderAndPaginationTotalOrder pins backend equivalence and the
// total order needed for paging: memrepo used created_at DESC while pgx uses
// created_at ASC, id ASC, and neither side had an id tiebreak in memrepo.
func TestListUsers_OrderAndPaginationTotalOrder(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 30; i++ {
		if _, err := r.CreateUser(ctx, domain.NewUser{
			ID:    "u" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			Email: "u" + string(rune('a'+i%26)) + string(rune('0'+i/26)) + "@example.com",
			Role:  "user", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for off := 0; off < 30; off += 7 {
		page, total, err := r.ListUsers(ctx, "", 7, off)
		if err != nil {
			t.Fatal(err)
		}
		if total != 30 {
			t.Fatalf("total = %d, want 30", total)
		}
		for _, u := range page {
			if seen[u.ID] {
				t.Fatalf("user %q returned twice across pages", u.ID)
			}
			seen[u.ID] = true
		}
	}
	if len(seen) != 30 {
		t.Fatalf("paging returned %d distinct users, want all 30", len(seen))
	}
	first, _, _ := r.ListUsers(ctx, "", 1, 0)
	second, _, _ := r.ListUsers(ctx, "", 1, 1)
	if first[0].ID > second[0].ID {
		t.Fatalf("ListUsers is not created_at ASC, id ASC: %q before %q", first[0].ID, second[0].ID)
	}
}

func TestListSessions_PaginationTotalOrder(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC().Truncate(time.Second)
	uid := "u1"
	for i := 0; i < 30; i++ {
		if err := r.CreateSession(ctx, domain.NewSession{
			ID:     "s" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			UserID: uid, TokenHash: "h" + string(rune('a'+i%26)) + string(rune('0'+i/26)),
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for off := 0; off < 30; off += 7 {
		page, total, err := r.ListSessions(ctx, domain.ListSessionsFilters{UserID: &uid, Limit: 7, Offset: off})
		if err != nil {
			t.Fatal(err)
		}
		if total != 30 {
			t.Fatalf("total = %d, want 30", total)
		}
		for _, s := range page {
			if seen[s.ID] {
				t.Fatalf("session %q returned twice across pages", s.ID)
			}
			seen[s.ID] = true
		}
	}
	if len(seen) != 30 {
		t.Fatalf("session paging returned %d distinct rows, want 30", len(seen))
	}
}

func TestDeviceCode_DuplicateUserCodeAndHashConflict(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC()
	mk := func(id, hash, code string) domain.NewDeviceCode {
		return domain.NewDeviceCode{ID: id, DeviceCodeHash: hash, UserCode: code, ClientID: "c", Status: "pending", ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	}
	if err := r.CreateDeviceCode(ctx, mk("d1", "h1", "ABCD-EFGH")); err != nil {
		t.Fatal(err)
	}
	if err := r.CreateDeviceCode(ctx, mk("d2", "h2", "ABCD-EFGH")); err != yautherr.ErrConflict {
		t.Fatalf("duplicate user_code returned %v, want ErrConflict", err)
	}
	if err := r.CreateDeviceCode(ctx, mk("d3", "h1", "IJKL-MNOP")); err != yautherr.ErrConflict {
		t.Fatalf("duplicate device_code_hash returned %v, want ErrConflict", err)
	}
}

func TestAPIKey_DuplicatePrefixConflicts(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC()
	uid := "u1"
	mk := func(id, hash string) domain.NewAPIKey {
		return domain.NewAPIKey{ID: id, UserID: &uid, KeyPrefix: "pre", KeyHash: hash, Name: id, CreatedAt: now, CreatedByUserID: uid}
	}
	if err := r.CreateAPIKey(ctx, mk("k1", "h1")); err != nil {
		t.Fatal(err)
	}
	if err := r.CreateAPIKey(ctx, mk("k2", "h2")); err != yautherr.ErrConflict {
		t.Fatalf("duplicate key_prefix returned %v, want ErrConflict", err)
	}
}

func TestInvitation_ExpiredNotPendingOrAcceptable(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC()
	if _, err := r.CreateOrganization(ctx, domain.NewOrganization{ID: "o1", Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	expired := now.Add(-time.Minute)
	if _, err := r.CreateInvitation(ctx, domain.NewInvitation{
		ID: "i1", OrganizationID: "o1", Email: "a@example.com", Role: "member",
		TokenHash: "t1", ExpiresAt: expired, CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	pending, err := r.ListPendingInvitationsForOrg(ctx, "o1")
	if err != nil || len(pending) != 0 {
		t.Fatalf("expired invitation listed as pending: %v err=%v", pending, err)
	}
	if _, err := r.MarkInvitationAccepted(ctx, "i1", now); err != yautherr.ErrNotFound {
		t.Fatalf("MarkInvitationAccepted on an expired invitation returned %v, want ErrNotFound", err)
	}
}

func TestDeleteConsentsByClientID_RemovesOnlyThatClient(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC()
	for _, c := range []domain.NewConsent{
		{ID: "c1", UserID: "u1", ClientID: "cli-a", Scopes: json.RawMessage(`["openid"]`), CreatedAt: now},
		{ID: "c2", UserID: "u2", ClientID: "cli-a", Scopes: json.RawMessage(`["openid"]`), CreatedAt: now},
		{ID: "c3", UserID: "u1", ClientID: "cli-b", Scopes: json.RawMessage(`["openid"]`), CreatedAt: now},
	} {
		if err := r.CreateConsent(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	n, err := r.DeleteConsentsByClientID(ctx, "cli-a")
	if err != nil || n != 2 {
		t.Fatalf("DeleteConsentsByClientID = (%d,%v), want (2,nil)", n, err)
	}
	if got, _ := r.GetConsentByUserAndClient(ctx, "u1", "cli-b"); got == nil {
		t.Fatal("deleting one client's consents removed another client's")
	}
}

// TestOrganizationDomain_LegacySpellingStillResolves pins the upgrade path:
// rows written before IDNA canonicalisation (raw Unicode/trailing dot) are
// still found by a canonical lookup, so a previously verified domain does not
// silently stop covering addresses.
func TestOrganizationDomain_LegacySpellingStillResolves(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC()
	// Simulate a pre-upgrade row by writing the internal map directly.
	r.mu.Lock()
	r.orgDomains["legacy"] = &domain.OrganizationDomain{
		ID: "legacy", OrganizationID: "o1", Domain: "münchen.de",
		Status: domain.DomainVerified, AutoJoinOnSignup: true,
		CreatedAt: now, UpdatedAt: now,
	}
	r.mu.Unlock()
	got, err := r.GetOrganizationDomainByDomain(ctx, "münchen.de")
	if err != nil || got == nil || got.ID != "legacy" {
		t.Fatalf("legacy domain did not resolve: got %+v err %v", got, err)
	}
	rows, err := r.ListVerifiedAutoJoinOrganizationDomains(ctx, "münchen.de")
	if err != nil || len(rows) != 1 {
		t.Fatalf("legacy auto-join lookup = %d rows, err %v", len(rows), err)
	}
}

// TestGetUserByEmail_LegacyFoldStillResolves pins the upgrade path: a row
// stored by the old ToLower path ("straße@…") is still found by a canonical
// lookup ("Straße@…" folds to "strasse@…"), so existing non-ASCII users can
// sign in before a backfill.
func TestGetUserByEmail_LegacyFoldStillResolves(t *testing.T) {
	ctx := context.Background()
	r := New()
	now := time.Now().UTC()
	r.mu.Lock()
	r.users["legacy-user"] = &domain.User{
		ID: "legacy-user", Email: "straße@corp.de", Role: "user",
		CreatedAt: now, UpdatedAt: now,
	}
	r.emailIdx["straße@corp.de"] = "legacy-user"
	r.mu.Unlock()

	u, err := r.GetUserByEmail(ctx, "Straße@corp.de")
	if err != nil || u == nil || u.ID != "legacy-user" {
		t.Fatalf("legacy email did not resolve: got %+v err %v", u, err)
	}
}

// TestListOrder_DirectionMatchesPgx uses distinct timestamps (the pagination
// tests above use ties to prove the total order, but cannot detect a direction
// flip). Users are ASC; sessions are DESC, matching the pgx queries.
func TestListOrder_DirectionMatchesPgx(t *testing.T) {
	ctx := context.Background()
	r := New()
	base := time.Now().UTC().Truncate(time.Second)
	for i, id := range []string{"u-old", "u-mid", "u-new"} {
		if _, err := r.CreateUser(ctx, domain.NewUser{
			ID: id, Email: id + "@example.com", Role: "user",
			CreatedAt: base.Add(time.Duration(i-2) * time.Hour), UpdatedAt: base,
		}); err != nil {
			t.Fatal(err)
		}
	}
	users, _, err := r.ListUsers(ctx, "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := []string{users[0].ID, users[1].ID, users[2].ID}; got[0] != "u-old" || got[2] != "u-new" {
		t.Fatalf("ListUsers order = %v, want oldest-first", got)
	}

	uid := "u-old"
	for i, id := range []string{"s-old", "s-mid", "s-new"} {
		if err := r.CreateSession(ctx, domain.NewSession{
			ID: id, UserID: uid, TokenHash: id,
			ExpiresAt: base.Add(time.Hour), CreatedAt: base.Add(time.Duration(i-2) * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	sessions, _, err := r.ListSessions(ctx, domain.ListSessionsFilters{UserID: &uid, Limit: 0})
	if err != nil {
		t.Fatal(err)
	}
	if got := []string{sessions[0].ID, sessions[1].ID, sessions[2].ID}; got[0] != "s-new" || got[2] != "s-old" {
		t.Fatalf("ListSessions order = %v, want newest-first", got)
	}
}
