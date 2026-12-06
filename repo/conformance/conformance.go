// Package conformance is a backend-agnostic conformance harness for
// repo.Repository implementations. It exercises every documented behavior
// (return values, sentinel errors, atomicity) across all sub-interfaces.
//
// Usage:
//
//	conformance.Suite{Name: "memrepo", New: func(t *testing.T) repo.Repository {
//		return memrepo.New()
//	}}.Run(t)
//
// Each test gets a fresh empty Repository via Suite.New, so cases don't share
// state between sub-tests.
package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

// Suite runs the conformance harness against a single backend.
type Suite struct {
	// Name identifies the backend in test output (e.g. "memrepo", "pgxrepo").
	Name string
	// New returns a fresh, empty repo.Repository for one test case.
	New func(t *testing.T) repo.Repository
}

// Run executes the full conformance suite. It groups cases by sub-interface
// under top-level subtests so `go test -run conformance/memrepo/users` works.
func (s Suite) Run(t *testing.T) {
	t.Helper()
	if s.Name == "" {
		t.Fatal("Suite.Name is required")
	}
	if s.New == nil {
		t.Fatal("Suite.New is required")
	}
	t.Run(s.Name, func(t *testing.T) {
		for _, group := range groups {
			group := group
			t.Run(group.name, func(t *testing.T) {
				for _, c := range group.cases {
					c := c
					t.Run(c.name, func(t *testing.T) {
						r := s.New(t)
						c.fn(t, r)
					})
				}
			})
		}
	})
}

type testCase struct {
	name string
	fn   func(t *testing.T, r repo.Repository)
}

type group struct {
	name  string
	cases []testCase
}

var groups = []group{
	{name: "users", cases: userCases},
	{name: "sessions", cases: sessionCases},
	{name: "passwords", cases: passwordCases},
	{name: "email_verifications", cases: emailVerificationCases},
	{name: "password_resets", cases: passwordResetCases},
	{name: "audit", cases: auditCases},
	{name: "challenges", cases: challengeCases},
	{name: "rate_limits", cases: rateLimitCases},
	{name: "revocations", cases: revocationCases},
	{name: "magic_links", cases: magicLinkCases},
	{name: "passkeys", cases: passkeyCases},
	{name: "totp", cases: totpCases},
	{name: "backup_codes", cases: backupCodeCases},
	{name: "oauth_accounts", cases: oauthAccountCases},
	{name: "oauth_states", cases: oauthStateCases},
	{name: "sso_login_states", cases: ssoLoginStateCases},
	{name: "refresh_tokens", cases: refreshTokenCases},
	{name: "api_keys", cases: apiKeyCases},
	{name: "oauth2_clients", cases: oauth2ClientCases},
	{name: "authorization_codes", cases: authorizationCodeCases},
	{name: "consents", cases: consentCases},
	{name: "device_codes", cases: deviceCodeCases},
	{name: "oidc_nonces", cases: oidcNonceCases},
	{name: "account_locks", cases: accountLockCases},
	{name: "unlock_tokens", cases: unlockTokenCases},
	{name: "webhooks", cases: webhookCases},
	{name: "webhook_deliveries", cases: webhookDeliveryCases},
	{name: "webhook_retries", cases: webhookRetryCases},
	{name: "memberships", cases: membershipCases},
	{name: "org_cascade", cases: orgCascadeCases},
	{name: "group_membership_status", cases: groupMembershipStatusCases},
	{name: "email_identity", cases: emailIdentityCases},
	{name: "org_domains", cases: orgDomainCases},
	{name: "metadata_document_clients", cases: metadataDocumentClientCases},
}

// ----- helpers -----

func ctx() context.Context { return context.Background() }

func nowUTC() time.Time { return time.Now().UTC().Truncate(time.Second) }

func ptr[T any](v T) *T { return &v }

func mustCreateUser(t *testing.T, r repo.Repository, id, email string) domain.User {
	t.Helper()
	now := nowUTC()
	u, err := r.CreateUser(ctx(), domain.NewUser{
		ID: id, Email: email, Role: "user", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", id, err)
	}
	return u
}

// ----- users -----

var userCases = []testCase{
	{"create_basic", func(t *testing.T, r repo.Repository) {
		u := mustCreateUser(t, r, "u1", "alice@example.com")
		if u.ID != "u1" || u.Email != "alice@example.com" || u.Role != "user" {
			t.Fatalf("unexpected user: %+v", u)
		}
	}},
	{"create_duplicate_email_returns_user_exists", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_, err := r.CreateUser(ctx(), domain.NewUser{
			ID: "u2", Email: "alice@example.com", Role: "user", CreatedAt: now, UpdatedAt: now,
		})
		if !errors.Is(err, yautherr.ErrUserExists) {
			t.Fatalf("expected ErrUserExists, got %v", err)
		}
	}},
	{"get_by_id_found", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		got, err := r.GetUserByID(ctx(), "u1")
		if err != nil || got == nil || got.ID != "u1" {
			t.Fatalf("unexpected: got=%+v err=%v", got, err)
		}
	}},
	{"get_by_id_not_found", func(t *testing.T, r repo.Repository) {
		got, err := r.GetUserByID(ctx(), "missing")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"get_by_email_found", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		got, err := r.GetUserByEmail(ctx(), "alice@example.com")
		if err != nil || got == nil || got.ID != "u1" {
			t.Fatalf("unexpected: got=%+v err=%v", got, err)
		}
	}},
	{"get_by_email_not_found_returns_not_found", func(t *testing.T, r repo.Repository) {
		got, err := r.GetUserByEmail(ctx(), "missing@example.com")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"any_user_exists", func(t *testing.T, r repo.Repository) {
		exists, err := r.AnyUserExists(ctx())
		if err != nil || exists {
			t.Fatalf("expected (false, nil); got (%v, %v)", exists, err)
		}
		mustCreateUser(t, r, "u1", "alice@example.com")
		exists, err = r.AnyUserExists(ctx())
		if err != nil || !exists {
			t.Fatalf("expected (true, nil); got (%v, %v)", exists, err)
		}
	}},
	{"update_user_email_and_role", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		newEmail := "alice2@example.com"
		newRole := "admin"
		updated, err := r.UpdateUser(ctx(), "u1", domain.UpdateUser{
			Email: &newEmail, Role: &newRole, UpdatedAt: ptr(nowUTC()),
		})
		if err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if updated.Email != newEmail || updated.Role != newRole {
			t.Fatalf("unexpected: %+v", updated)
		}
		got, _ := r.GetUserByEmail(ctx(), newEmail)
		if got == nil || got.ID != "u1" {
			t.Fatalf("email index not updated: %+v", got)
		}
	}},
	{"update_user_claimed_at_is_stored_and_left_alone_by_other_updates", func(t *testing.T, r repo.Repository) {
		u := mustCreateUser(t, r, "u1", "alice@example.com")
		if u.ClaimedAt != nil {
			t.Fatalf("a new user must not read as claimed; got %v", u.ClaimedAt)
		}
		claimedAt := nowUTC().Truncate(time.Second)
		if _, err := r.UpdateUser(ctx(), "u1", domain.UpdateUser{ClaimedAt: &claimedAt}); err != nil {
			t.Fatalf("UpdateUser(ClaimedAt): %v", err)
		}
		role := "admin"
		if _, err := r.UpdateUser(ctx(), "u1", domain.UpdateUser{Role: &role}); err != nil {
			t.Fatalf("UpdateUser(Role): %v", err)
		}
		got, err := r.GetUserByID(ctx(), "u1")
		if err != nil {
			t.Fatalf("GetUserByID: %v", err)
		}
		if got.ClaimedAt == nil || !got.ClaimedAt.Equal(claimedAt) {
			t.Fatalf("ClaimedAt = %v, want %v", got.ClaimedAt, claimedAt)
		}
	}},
	{"update_user_not_found", func(t *testing.T, r repo.Repository) {
		newRole := "admin"
		_, err := r.UpdateUser(ctx(), "missing", domain.UpdateUser{Role: &newRole})
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
	}},
	{"create_user_must_change_password_defaults_false", func(t *testing.T, r repo.Repository) {
		u := mustCreateUser(t, r, "u1", "alice@example.com")
		if u.MustChangePassword {
			t.Fatalf("expected MustChangePassword=false by default, got true")
		}
		got, err := r.GetUserByID(ctx(), "u1")
		if err != nil || got == nil || got.MustChangePassword {
			t.Fatalf("expected stored false; got=%+v err=%v", got, err)
		}
	}},
	{"create_user_must_change_password_true_round_trips", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		u, err := r.CreateUser(ctx(), domain.NewUser{
			ID: "u1", Email: "alice@example.com", Role: "user",
			MustChangePassword: true, CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		if !u.MustChangePassword {
			t.Fatalf("expected MustChangePassword=true on create return")
		}
		got, err := r.GetUserByID(ctx(), "u1")
		if err != nil || got == nil || !got.MustChangePassword {
			t.Fatalf("expected stored true; got=%+v err=%v", got, err)
		}
	}},
	{"set_user_must_change_password_set_and_clear", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		if err := r.SetUserMustChangePassword(ctx(), "u1", true); err != nil {
			t.Fatalf("SetUserMustChangePassword(true): %v", err)
		}
		got, err := r.GetUserByID(ctx(), "u1")
		if err != nil || got == nil || !got.MustChangePassword {
			t.Fatalf("expected true after set; got=%+v err=%v", got, err)
		}
		if err := r.SetUserMustChangePassword(ctx(), "u1", false); err != nil {
			t.Fatalf("SetUserMustChangePassword(false): %v", err)
		}
		got, err = r.GetUserByID(ctx(), "u1")
		if err != nil || got == nil || got.MustChangePassword {
			t.Fatalf("expected false after clear; got=%+v err=%v", got, err)
		}
	}},
	{"set_user_must_change_password_not_found", func(t *testing.T, r repo.Repository) {
		err := r.SetUserMustChangePassword(ctx(), "missing", true)
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
	}},
	{"delete_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		if err := r.DeleteUser(ctx(), "u1"); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		got, err := r.GetUserByID(ctx(), "u1")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after delete, got (%+v, %v)", got, err)
		}
	}},
	{"list_users_pagination_and_search", func(t *testing.T, r repo.Repository) {
		for i, email := range []string{"alice@example.com", "bob@example.com", "carol@example.com"} {
			mustCreateUser(t, r, fmt.Sprintf("u%d", i+1), email)
			time.Sleep(time.Millisecond)
		}
		all, total, err := r.ListUsers(ctx(), "", 0, 0)
		if err != nil {
			t.Fatalf("ListUsers: %v", err)
		}
		if total != 3 || len(all) != 3 {
			t.Fatalf("expected 3, got len=%d total=%d", len(all), total)
		}
		// search filter — case-insensitive on email substring.
		filtered, total, err := r.ListUsers(ctx(), "BoB", 0, 0)
		if err != nil {
			t.Fatalf("ListUsers search: %v", err)
		}
		if total != 1 || len(filtered) != 1 || filtered[0].Email != "bob@example.com" {
			t.Fatalf("unexpected: total=%d list=%+v", total, filtered)
		}
		// pagination: limit 1, offset 1.
		page, total, err := r.ListUsers(ctx(), "", 1, 1)
		if err != nil {
			t.Fatalf("ListUsers paginate: %v", err)
		}
		if total != 3 || len(page) != 1 {
			t.Fatalf("expected total=3 len=1, got total=%d len=%d", total, len(page))
		}
	}},
	{"search_escapes_like_wildcards", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		// "%", "_" and "\" are LIKE metacharacters/escape characters, not
		// literal text. An unescaped search term turns into a
		// match-everything pattern (and defeats any index on the column).
		// Backends MUST escape LIKE wildcards so these match only rows
		// containing the literal character — i.e. normally zero rows.
		for _, term := range []string{"%", "_", "%_%", "\\", "%%"} {
			got, total, err := r.ListUsers(ctx(), term, 0, 0)
			if err != nil {
				t.Fatalf("ListUsers(%q): %v", term, err)
			}
			if total != 0 || len(got) != 0 {
				t.Fatalf("ListUsers(%q) matched %d rows; want 0 (wildcard must not match everything)", term, total)
			}
		}
		// Ordinary substring search still works after the escaping change.
		got, total, err := r.ListUsers(ctx(), "alice", 0, 0)
		if err != nil {
			t.Fatalf("ListUsers(alice): %v", err)
		}
		if total != 1 || len(got) != 1 || got[0].Email != "alice@example.com" {
			t.Fatalf("literal search broke: total=%d list=%+v", total, got)
		}
	}},
	{"delete_user_cascades", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		u1 := "u1"
		if _, err := r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrganization: %v", err)
		}
		if _, err := r.CreateGroup(ctx(), domain.NewGroup{
			ID: "g1", OrganizationID: "o1", Name: "engineers", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateGroup: %v", err)
		}
		must := func(op string, err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: %v", op, err)
			}
		}
		must("CreateSession", r.CreateSession(ctx(), domain.NewSession{
			ID: "s1", UserID: "u1", TokenHash: "h1", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		must("CreateRefreshToken", r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: "rt1", UserID: "u1", TokenHash: "rh1", FamilyID: "fam1",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		must("CreateAPIKey", r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", UserID: strRef("u1"), KeyPrefix: "pre_1", KeyHash: "kh",
			Name: "k", Scopes: json.RawMessage(`[]`), CreatedAt: now, CreatedByUserID: "u1",
		}))
		must("CreateOAuthAccount", r.CreateOAuthAccount(ctx(), domain.NewOAuthAccount{
			ID: "oa1", UserID: "u1", Provider: "google", ProviderUserID: "g1",
			CreatedAt: now, UpdatedAt: now,
		}))
		must("CreateConsent", r.CreateConsent(ctx(), domain.NewConsent{
			ID: "c1", UserID: "u1", ClientID: "cli", CreatedAt: now,
		}))
		must("CreateMembership", func() error {
			_, err := r.CreateMembership(ctx(), domain.NewMembership{
				ID: "m1", OrganizationID: "o1", UserID: "u1",
				Role: "member", Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
			})
			return err
		}())
		must("AddGroupMember", r.AddGroupMember(ctx(), "g1", "u1", now))
		must("AssignClientRole", r.AssignClientRole(ctx(), domain.NewClientRoleAssignment{
			ID: "cra1", ClientID: "cli", Role: "viewer", UserID: &u1, CreatedAt: now,
		}))
		must("CreatePasskey", r.CreatePasskey(ctx(), domain.NewWebauthnCredential{
			ID: "p1", UserID: "u1", Name: "key", Credential: json.RawMessage(`{}`), CreatedAt: now,
		}))
		must("CreateTOTP", r.CreateTOTP(ctx(), domain.NewTOTPSecret{
			ID: "t1", UserID: "u1", EncryptedSecret: "enc", CreatedAt: now,
		}))
		must("CreateBackupCode", r.CreateBackupCode(ctx(), domain.NewBackupCode{
			ID: "b1", UserID: "u1", CodeHash: "ch", CreatedAt: now,
		}))
		must("UpsertPassword", r.UpsertPassword(ctx(), domain.NewPassword{
			UserID: "u1", PasswordHash: "ph",
		}))
		must("AppendPasswordHistory", r.AppendPasswordHistory(ctx(), domain.NewPasswordHistory{
			ID: "ph1", UserID: "u1", PasswordHash: "old", CreatedAt: now,
		}))
		must("CreateEmailVerification", r.CreateEmailVerification(ctx(), domain.NewEmailVerification{
			ID: "ev1", UserID: "u1", TokenHash: "evh", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		must("CreatePasswordReset", r.CreatePasswordReset(ctx(), domain.NewPasswordReset{
			ID: "pr1", UserID: "u1", TokenHash: "prh", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		must("CreateUnlockToken", r.CreateUnlockToken(ctx(), domain.NewUnlockToken{
			ID: "ut1", UserID: "u1", TokenHash: "uth", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		must("CreateExternalIdentity", func() error {
			_, err := r.CreateExternalIdentity(ctx(), domain.NewExternalIdentity{
				ID: "e1", UserID: "u1", Provider: "google", ExternalID: "ext1",
			})
			return err
		}())
		must("CreateAuthorizationCode", r.CreateAuthorizationCode(ctx(), domain.NewAuthorizationCode{
			ID: "ac1", CodeHash: "ach", ClientID: "cli", UserID: "u1",
			RedirectURI: "https://x/cb", CodeChallenge: "cc", CodeChallengeMethod: "S256",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		must("CreateOIDCNonce", r.CreateOIDCNonce(ctx(), domain.NewOIDCNonce{
			ID: "n1", NonceHash: "nh1", AuthorizationCodeID: "ac1", CreatedAt: now,
		}))
		must("CreateDeviceCode", r.CreateDeviceCode(ctx(), domain.NewDeviceCode{
			ID: "d1", DeviceCodeHash: "ddh", UserCode: "ABCD-1234", ClientID: "cli",
			UserID: &u1, Status: "approved", Interval: 5,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		must("CreateMagicLink", r.CreateMagicLink(ctx(), domain.NewMagicLink{
			ID: "ml1", Email: "alice@example.com", TokenHash: "mlh",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))
		if _, err := r.CreateAccountLock(ctx(), domain.NewAccountLock{
			ID: "l1", UserID: "u1", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateAccountLock: %v", err)
		}
		// A second user's rows pin over-deletion: they must survive.
		must("CreateSession(u2)", r.CreateSession(ctx(), domain.NewSession{
			ID: "s2", UserID: "u2", TokenHash: "h2", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}))

		if err := r.DeleteUser(ctx(), "u1"); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		if got, err := r.GetUserByID(ctx(), "u1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("user row survived: (%+v, %v)", got, err)
		}
		if got, err := r.GetUserByEmail(ctx(), "alice@example.com"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("user email index survived: (%+v, %v)", got, err)
		}
		if got, err := r.GetSessionByTokenHash(ctx(), "h1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("session survived: (%+v, %v)", got, err)
		}
		if got, err := r.GetSessionByID(ctx(), "s1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("session by id survived: (%+v, %v)", got, err)
		}
		if got, err := r.GetRefreshTokenByHash(ctx(), "rh1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("refresh token survived: (%+v, %v)", got, err)
		}
		if got, err := r.GetAPIKeyByPrefix(ctx(), "pre_1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("api key survived: (%+v, %v)", got, err)
		}
		if ks, err := r.ListAPIKeysByUserID(ctx(), "u1"); err != nil || len(ks) != 0 {
			t.Errorf("api keys by user survived: (%v, %v)", ks, err)
		}
		if got, err := r.GetOAuthAccountByProviderAndProviderUserID(ctx(), "google", "g1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("oauth account survived: (%+v, %v)", got, err)
		}
		if cs, err := r.ListConsentsByUserID(ctx(), "u1"); err != nil || len(cs) != 0 {
			t.Errorf("consents survived: (%v, %v)", cs, err)
		}
		if m, err := r.GetMembershipByOrgUser(ctx(), "o1", "u1"); m != nil || err != nil {
			t.Errorf("membership survived: (%+v, %v)", m, err)
		}
		if ok, err := r.IsGroupMember(ctx(), "g1", "u1"); err != nil || ok {
			t.Errorf("group membership survived: (%v, %v)", ok, err)
		}
		if roles, err := r.ResolveUserRolesForClient(ctx(), "cli", "u1"); err != nil || len(roles) != 0 {
			t.Errorf("client role assignment survived: (%v, %v)", roles, err)
		}
		if ps, err := r.GetPasskeysByUserID(ctx(), "u1"); err != nil || len(ps) != 0 {
			t.Errorf("passkeys survived: (%v, %v)", ps, err)
		}
		if got, err := r.GetTOTPByUserID(ctx(), "u1", nil); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("totp survived: (%+v, %v)", got, err)
		}
		if bs, err := r.GetUnusedBackupCodesByUserID(ctx(), "u1"); err != nil || len(bs) != 0 {
			t.Errorf("backup codes survived: (%v, %v)", bs, err)
		}
		if got, err := r.GetPasswordByUserID(ctx(), "u1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("password survived: (%+v, %v)", got, err)
		}
		if hs, err := r.GetPasswordHistory(ctx(), "u1", 10); err != nil || len(hs) != 0 {
			t.Errorf("password history survived: (%v, %v)", hs, err)
		}
		if n, err := r.DeleteEmailVerificationsForUser(ctx(), "u1"); err != nil || n != 0 {
			t.Errorf("email verifications survived: deleted=%d err=%v", n, err)
		}
		if n, err := r.DeleteUnusedPasswordResetsForUser(ctx(), "u1"); err != nil || n != 0 {
			t.Errorf("password resets survived: deleted=%d err=%v", n, err)
		}
		if got, err := r.GetUnlockTokenByHash(ctx(), "uth"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("unlock token survived: (%+v, %v)", got, err)
		}
		if es, err := r.ListExternalIdentitiesByUser(ctx(), "u1"); err != nil || len(es) != 0 {
			t.Errorf("external identities survived: (%v, %v)", es, err)
		}
		if got, err := r.GetAuthorizationCodeByHash(ctx(), "ach"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("authorization code survived: (%+v, %v)", got, err)
		}
		if got, err := r.GetOIDCNonceByHash(ctx(), "nh1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("oidc nonce survived: (%+v, %v)", got, err)
		}
		if got, err := r.GetDeviceCodeByDeviceCodeHash(ctx(), "ddh"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("device code survived: (%+v, %v)", got, err)
		}
		if n, err := r.DeleteUnusedMagicLinksForEmail(ctx(), "alice@example.com"); err != nil || n != 0 {
			t.Errorf("magic links survived: deleted=%d err=%v", n, err)
		}
		if got, err := r.GetAccountLockByUserID(ctx(), "u1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Errorf("account lock survived: (%+v, %v)", got, err)
		}
		// Over-deletion pin: u2's session is untouched.
		if got, err := r.GetSessionByTokenHash(ctx(), "h2"); err != nil || got == nil || got.UserID != "u2" {
			t.Errorf("over-deletion: u2's session gone: (%+v, %v)", got, err)
		}
	}},
}

// ----- sessions -----

var sessionCases = []testCase{
	{"create_and_get_by_token_hash", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		if err := r.CreateSession(ctx(), domain.NewSession{
			ID: "s1", UserID: "u1", TokenHash: "h1",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		got, err := r.GetSessionByTokenHash(ctx(), "h1")
		if err != nil || got == nil || got.UserID != "u1" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"get_by_token_hash_not_found", func(t *testing.T, r repo.Repository) {
		got, err := r.GetSessionByTokenHash(ctx(), "missing")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"delete_session_by_token_hash", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateSession(ctx(), domain.NewSession{
			ID: "s1", UserID: "u1", TokenHash: "h1", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		ok, err := r.DeleteSession(ctx(), "h1")
		if err != nil || !ok {
			t.Fatalf("expected ok=true; got (%v, %v)", ok, err)
		}
		ok, err = r.DeleteSession(ctx(), "h1")
		if err != nil || ok {
			t.Fatalf("expected ok=false on second delete; got (%v, %v)", ok, err)
		}
	}},
	{"delete_other_user_sessions", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		for i, h := range []string{"h1", "h2", "h3"} {
			_ = r.CreateSession(ctx(), domain.NewSession{
				ID:     fmt.Sprintf("s%d", i+1),
				UserID: "u1", TokenHash: h,
				ExpiresAt: now.Add(time.Hour), CreatedAt: now,
			})
		}
		n, err := r.DeleteOtherUserSessions(ctx(), "u1", "h2")
		if err != nil || n != 2 {
			t.Fatalf("expected n=2; got (%d, %v)", n, err)
		}
		got, err := r.GetSessionByTokenHash(ctx(), "h2")
		if err != nil || got == nil {
			t.Fatalf("kept session missing: %+v err=%v", got, err)
		}
	}},
	{"delete_expired_sessions", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateSession(ctx(), domain.NewSession{
			ID: "s_old", UserID: "u1", TokenHash: "h_old",
			ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour),
		})
		_ = r.CreateSession(ctx(), domain.NewSession{
			ID: "s_new", UserID: "u1", TokenHash: "h_new",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		n, err := r.DeleteExpiredSessions(ctx(), now)
		if err != nil || n != 1 {
			t.Fatalf("expected n=1; got (%d, %v)", n, err)
		}
		got, _ := r.GetSessionByTokenHash(ctx(), "h_new")
		if got == nil {
			t.Fatalf("non-expired session deleted")
		}
	}},
	{"list_sessions_filter_by_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		now := nowUTC()
		for i, uid := range []string{"u1", "u1", "u2"} {
			_ = r.CreateSession(ctx(), domain.NewSession{
				ID: fmt.Sprintf("s%d", i+1), UserID: uid,
				TokenHash: fmt.Sprintf("h%d", i+1),
				ExpiresAt: now.Add(time.Hour), CreatedAt: now,
			})
		}
		uid := "u1"
		got, total, err := r.ListSessions(ctx(), domain.ListSessionsFilters{UserID: &uid})
		if err != nil {
			t.Fatalf("ListSessions: %v", err)
		}
		if total != 2 || len(got) != 2 {
			t.Fatalf("expected 2 for u1; got total=%d list=%d", total, len(got))
		}
	}},
	{"set_session_active_org_round_trip", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		if err := r.CreateSession(ctx(), domain.NewSession{
			ID: "s1", UserID: "u1", TokenHash: "h1",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		got, err := r.GetSessionByTokenHash(ctx(), "h1")
		if err != nil || got == nil {
			t.Fatalf("setup get: %+v err=%v", got, err)
		}
		if got.ActiveOrgID != nil {
			t.Fatalf("fresh session ActiveOrgID should be nil; got %v", *got.ActiveOrgID)
		}
		org := "org-1"
		if err := r.SetSessionActiveOrg(ctx(), "s1", &org); err != nil {
			t.Fatalf("SetSessionActiveOrg: %v", err)
		}
		got, err = r.GetSessionByTokenHash(ctx(), "h1")
		if err != nil || got == nil || got.ActiveOrgID == nil || *got.ActiveOrgID != "org-1" {
			t.Fatalf("after set, expected ActiveOrgID=org-1; got %+v err=%v", got, err)
		}
		// Clear by passing nil.
		if err := r.SetSessionActiveOrg(ctx(), "s1", nil); err != nil {
			t.Fatalf("SetSessionActiveOrg(nil): %v", err)
		}
		got, _ = r.GetSessionByTokenHash(ctx(), "h1")
		if got == nil || got.ActiveOrgID != nil {
			t.Fatalf("after clear, expected ActiveOrgID=nil; got %+v", got)
		}
	}},
	{"set_session_active_org_not_found", func(t *testing.T, r repo.Repository) {
		org := "org-1"
		err := r.SetSessionActiveOrg(ctx(), "nope", &org)
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound; got %v", err)
		}
	}},
}

// ----- passwords -----

var passwordCases = []testCase{
	{"upsert_insert_then_update", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		if err := r.UpsertPassword(ctx(), domain.NewPassword{UserID: "u1", PasswordHash: "v1"}); err != nil {
			t.Fatalf("insert: %v", err)
		}
		if err := r.UpsertPassword(ctx(), domain.NewPassword{UserID: "u1", PasswordHash: "v2"}); err != nil {
			t.Fatalf("update: %v", err)
		}
		got, err := r.GetPasswordByUserID(ctx(), "u1")
		if err != nil || got == nil || got.PasswordHash != "v2" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"delete_password_removes_it_and_is_idempotent", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		for _, id := range []string{"u1", "u2"} {
			if err := r.UpsertPassword(ctx(), domain.NewPassword{UserID: id, PasswordHash: "h-" + id}); err != nil {
				t.Fatalf("UpsertPassword(%s): %v", id, err)
			}
		}
		if err := r.DeletePassword(ctx(), "u1"); err != nil {
			t.Fatalf("DeletePassword: %v", err)
		}
		if got, err := r.GetPasswordByUserID(ctx(), "u1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("after delete expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
		if got, err := r.GetPasswordByUserID(ctx(), "u2"); err != nil || got == nil || got.PasswordHash != "h-u2" {
			t.Fatalf("another user's password must survive; got (%+v, %v)", got, err)
		}
		if err := r.DeletePassword(ctx(), "u1"); err != nil {
			t.Fatalf("second DeletePassword must be a no-op; got %v", err)
		}
	}},
	{"replace_password_stores_only_over_the_hash_it_was_given", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		for _, id := range []string{"u1", "u2"} {
			if err := r.UpsertPassword(ctx(), domain.NewPassword{UserID: id, PasswordHash: "h-" + id}); err != nil {
				t.Fatalf("UpsertPassword(%s): %v", id, err)
			}
		}
		stored, err := r.ReplacePassword(ctx(), domain.NewPassword{UserID: "u1", PasswordHash: "stale-write"}, "not-the-stored-hash")
		if err != nil || stored {
			t.Fatalf("replace over a different hash: stored=%v err=%v, want false, nil", stored, err)
		}
		if got, _ := r.GetPasswordByUserID(ctx(), "u1"); got == nil || got.PasswordHash != "h-u1" {
			t.Fatalf("a refused replace changed the password: %+v", got)
		}
		stored, err = r.ReplacePassword(ctx(), domain.NewPassword{UserID: "u1", PasswordHash: "h-u1-new"}, "h-u1")
		if err != nil || !stored {
			t.Fatalf("replace over the stored hash: stored=%v err=%v, want true, nil", stored, err)
		}
		if got, _ := r.GetPasswordByUserID(ctx(), "u1"); got == nil || got.PasswordHash != "h-u1-new" {
			t.Fatalf("replace did not store the new hash: %+v", got)
		}
		if got, _ := r.GetPasswordByUserID(ctx(), "u2"); got == nil || got.PasswordHash != "h-u2" {
			t.Fatalf("another user's password must survive; got %+v", got)
		}
		if err := r.DeletePassword(ctx(), "u1"); err != nil {
			t.Fatalf("DeletePassword: %v", err)
		}
		stored, err = r.ReplacePassword(ctx(), domain.NewPassword{UserID: "u1", PasswordHash: "after-delete"}, "h-u1-new")
		if err != nil || stored {
			t.Fatalf("replace after delete: stored=%v err=%v, want false, nil", stored, err)
		}
		if got, err := r.GetPasswordByUserID(ctx(), "u1"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("replace after delete put a password back: (%+v, %v)", got, err)
		}
	}},
	{"get_password_not_found", func(t *testing.T, r repo.Repository) {
		got, err := r.GetPasswordByUserID(ctx(), "no-user")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
}

// ----- email verifications -----

var emailVerificationCases = []testCase{
	{"create_and_consume_atomic_single_use", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		if err := r.CreateEmailVerification(ctx(), domain.NewEmailVerification{
			ID: "ev1", UserID: "u1", TokenHash: "tok", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateEmailVerification: %v", err)
		}
		got, err := r.ConsumeEmailVerification(ctx(), "tok")
		if err != nil || got == nil || got.UserID != "u1" {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		got2, err := r.ConsumeEmailVerification(ctx(), "tok")
		if got2 != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second consume should be (nil, ErrNotFound); got (%+v, %v)", got2, err)
		}
	}},
	{"consume_expired_returns_not_found", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateEmailVerification(ctx(), domain.NewEmailVerification{
			ID: "ev1", UserID: "u1", TokenHash: "tok",
			ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour),
		})
		got, err := r.ConsumeEmailVerification(ctx(), "tok")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"delete_for_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateEmailVerification(ctx(), domain.NewEmailVerification{
			ID: "ev1", UserID: "u1", TokenHash: "t1", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		_ = r.CreateEmailVerification(ctx(), domain.NewEmailVerification{
			ID: "ev2", UserID: "u1", TokenHash: "t2", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		n, err := r.DeleteEmailVerificationsForUser(ctx(), "u1")
		if err != nil || n != 2 {
			t.Fatalf("expected n=2; got (%d, %v)", n, err)
		}
	}},
}

// ----- password resets -----

var passwordResetCases = []testCase{
	{"create_and_consume_marks_used", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreatePasswordReset(ctx(), domain.NewPasswordReset{
			ID: "p1", UserID: "u1", TokenHash: "t",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.ConsumePasswordReset(ctx(), "t")
		if err != nil || got == nil {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		got2, err := r.ConsumePasswordReset(ctx(), "t")
		if got2 != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second consume: %+v err=%v", got2, err)
		}
	}},
	{"consume_expired_returns_not_found", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreatePasswordReset(ctx(), domain.NewPasswordReset{
			ID: "p1", UserID: "u1", TokenHash: "t",
			ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour),
		})
		got, err := r.ConsumePasswordReset(ctx(), "t")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"delete_unused_for_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreatePasswordReset(ctx(), domain.NewPasswordReset{
			ID: "p1", UserID: "u1", TokenHash: "t1", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		n, err := r.DeleteUnusedPasswordResetsForUser(ctx(), "u1")
		if err != nil || n != 1 {
			t.Fatalf("expected n=1; got (%d, %v)", n, err)
		}
	}},
}

// ----- audit -----

var auditCases = []testCase{
	{"log_and_list_filter_by_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		now := nowUTC()
		_ = r.LogAuditEvent(ctx(), domain.NewAuditLog{
			ID: "a1", UserID: ptr("u1"), EventType: "login", CreatedAt: now,
		})
		_ = r.LogAuditEvent(ctx(), domain.NewAuditLog{
			ID: "a2", UserID: ptr("u2"), EventType: "login", CreatedAt: now.Add(time.Second),
		})
		uid := "u1"
		out, err := r.ListAuditLog(ctx(), domain.ListAuditFilters{UserID: &uid})
		if err != nil {
			t.Fatalf("ListAuditLog: %v", err)
		}
		if len(out) != 1 || *out[0].UserID != "u1" {
			t.Fatalf("unexpected: %+v", out)
		}
	}},
	{"list_filter_by_event_type", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.LogAuditEvent(ctx(), domain.NewAuditLog{ID: "a1", EventType: "login", CreatedAt: now})
		_ = r.LogAuditEvent(ctx(), domain.NewAuditLog{ID: "a2", EventType: "logout", CreatedAt: now.Add(time.Second)})
		ev := "logout"
		out, err := r.ListAuditLog(ctx(), domain.ListAuditFilters{EventType: &ev})
		if err != nil {
			t.Fatalf("ListAuditLog: %v", err)
		}
		if len(out) != 1 || out[0].EventType != "logout" {
			t.Fatalf("unexpected: %+v", out)
		}
	}},
}

// ----- challenges -----

var challengeCases = []testCase{
	{"set_get_round_trip", func(t *testing.T, r repo.Repository) {
		if err := r.SetChallenge(ctx(), "k1", "v1", time.Minute); err != nil {
			t.Fatalf("SetChallenge: %v", err)
		}
		got, err := r.GetChallenge(ctx(), "k1")
		if err != nil || got == nil || got.Value != "v1" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"consume_single_use", func(t *testing.T, r repo.Repository) {
		_ = r.SetChallenge(ctx(), "k1", "v1", time.Minute)
		got, err := r.ConsumeChallenge(ctx(), "k1")
		if err != nil || got == nil || got.Value != "v1" {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		got2, err := r.ConsumeChallenge(ctx(), "k1")
		if got2 != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second consume: %+v err=%v", got2, err)
		}
	}},
	{"get_expired_returns_not_found", func(t *testing.T, r repo.Repository) {
		_ = r.SetChallenge(ctx(), "k1", "v1", time.Nanosecond)
		time.Sleep(2 * time.Millisecond)
		got, err := r.GetChallenge(ctx(), "k1")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"delete_challenge_idempotent", func(t *testing.T, r repo.Repository) {
		_ = r.SetChallenge(ctx(), "k1", "v1", time.Minute)
		if err := r.DeleteChallenge(ctx(), "k1"); err != nil {
			t.Fatalf("DeleteChallenge: %v", err)
		}
		// second delete must not error.
		if err := r.DeleteChallenge(ctx(), "k1"); err != nil {
			t.Fatalf("DeleteChallenge (second): %v", err)
		}
	}},
}

// ----- rate limits -----

var rateLimitCases = []testCase{
	{"increment_then_deny_past_limit", func(t *testing.T, r repo.Repository) {
		key := "rl"
		for i := 0; i < 2; i++ {
			res, err := r.CheckRateLimit(ctx(), key, 2, time.Minute)
			if err != nil || !res.Allowed {
				t.Fatalf("call %d: allowed=%v err=%v", i+1, res.Allowed, err)
			}
		}
		res, err := r.CheckRateLimit(ctx(), key, 2, time.Minute)
		if err != nil {
			t.Fatalf("CheckRateLimit: %v", err)
		}
		if res.Allowed {
			t.Fatalf("expected denial after limit; got allowed=true")
		}
	}},
}

// ----- revocations -----

var revocationCases = []testCase{
	{"revoke_then_is_revoked_true", func(t *testing.T, r repo.Repository) {
		if err := r.RevokeToken(ctx(), "jti1", time.Minute); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
		ok, err := r.IsTokenRevoked(ctx(), "jti1")
		if err != nil || !ok {
			t.Fatalf("expected (true, nil); got (%v, %v)", ok, err)
		}
	}},
	{"unknown_jti_is_not_revoked", func(t *testing.T, r repo.Repository) {
		ok, err := r.IsTokenRevoked(ctx(), "missing")
		if err != nil || ok {
			t.Fatalf("expected (false, nil); got (%v, %v)", ok, err)
		}
	}},
}

// ----- magic links -----

var magicLinkCases = []testCase{
	{"create_and_consume_single_use", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateMagicLink(ctx(), domain.NewMagicLink{
			ID: "m1", Email: "alice@example.com", TokenHash: "t",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.ConsumeMagicLink(ctx(), "t")
		if err != nil || got == nil {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		got2, err := r.ConsumeMagicLink(ctx(), "t")
		if got2 != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second consume: %+v err=%v", got2, err)
		}
	}},
	{"get_unused_by_token_hash", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateMagicLink(ctx(), domain.NewMagicLink{
			ID: "m1", Email: "alice@example.com", TokenHash: "t",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.GetUnusedMagicLinkByTokenHash(ctx(), "t")
		if err != nil || got == nil {
			t.Fatalf("expected found; got %+v err=%v", got, err)
		}
	}},
}

// ----- passkeys -----

var passkeyCases = []testCase{
	{"create_get_by_id_and_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreatePasskey(ctx(), domain.NewWebauthnCredential{
			ID: "pk1", UserID: "u1", Name: "device", Credential: json.RawMessage(`{}`), CreatedAt: now,
		})
		got, err := r.GetPasskeyByIDAndUser(ctx(), "pk1", "u1")
		if err != nil || got == nil {
			t.Fatalf("expected found; got %+v err=%v", got, err)
		}
	}},
	{"get_by_user_lists", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreatePasskey(ctx(), domain.NewWebauthnCredential{ID: "pk1", UserID: "u1", Name: "a", Credential: json.RawMessage(`{}`), CreatedAt: now})
		_ = r.CreatePasskey(ctx(), domain.NewWebauthnCredential{ID: "pk2", UserID: "u1", Name: "b", Credential: json.RawMessage(`{}`), CreatedAt: now})
		out, err := r.GetPasskeysByUserID(ctx(), "u1")
		if err != nil || len(out) != 2 {
			t.Fatalf("expected len=2; got len=%d err=%v", len(out), err)
		}
	}},
	{"delete_passkey_not_found", func(t *testing.T, r repo.Repository) {
		err := r.DeletePasskey(ctx(), "missing")
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound; got %v", err)
		}
	}},
	// UpdatePasskeyCredential is what carries an accepted assertion's SIGN
	// COUNTER back to the row. A backend that drops the blob (or writes only
	// last_used_at, which is what the passkey plugin itself used to do) freezes
	// the counter at its registration value and silently disables WebAuthn L3
	// §7.2 step 24 — cloned-authenticator detection — for that deployment. Both
	// columns are asserted because they move in one statement and either one
	// going missing is a real defect.
	{"update_credential_round_trip", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		if err := r.CreatePasskey(ctx(), domain.NewWebauthnCredential{
			ID: "pk1", UserID: "u1", Name: "device",
			Credential: json.RawMessage(`{"signCount":0}`), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreatePasskey: %v", err)
		}

		used := now.Add(time.Minute)
		if err := r.UpdatePasskeyCredential(ctx(), "pk1", json.RawMessage(`{"signCount":7}`), used); err != nil {
			t.Fatalf("UpdatePasskeyCredential: %v", err)
		}

		got, err := r.GetPasskeyByIDAndUser(ctx(), "pk1", "u1")
		if err != nil || got == nil {
			t.Fatalf("expected found; got %+v err=%v", got, err)
		}
		if string(got.Credential) != `{"signCount":7}` {
			t.Fatalf("credential blob not persisted; got %q", string(got.Credential))
		}
		if got.LastUsedAt == nil || !got.LastUsedAt.UTC().Equal(used.UTC()) {
			t.Fatalf("last_used_at not stamped by the same write; got %v want %v", got.LastUsedAt, used.UTC())
		}
	}},
	{"update_credential_not_found", func(t *testing.T, r repo.Repository) {
		err := r.UpdatePasskeyCredential(ctx(), "missing", json.RawMessage(`{}`), nowUTC())
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound; got %v", err)
		}
	}},
}

// ----- totp -----

var totpCases = []testCase{
	{"create_get_by_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateTOTP(ctx(), domain.NewTOTPSecret{
			ID: "t1", UserID: "u1", EncryptedSecret: "secret", Verified: false, CreatedAt: now,
		})
		got, err := r.GetTOTPByUserID(ctx(), "u1", nil)
		if err != nil || got == nil || got.Verified {
			t.Fatalf("expected unverified TOTP; got %+v err=%v", got, err)
		}
	}},
	{"verified_only_filter", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateTOTP(ctx(), domain.NewTOTPSecret{
			ID: "t1", UserID: "u1", EncryptedSecret: "s", Verified: false, CreatedAt: now,
		})
		verified := true
		got, err := r.GetTOTPByUserID(ctx(), "u1", &verified)
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected not found for verified-only; got %+v err=%v", got, err)
		}
		if err := r.MarkTOTPVerified(ctx(), "t1"); err != nil {
			t.Fatalf("MarkTOTPVerified: %v", err)
		}
		got, err = r.GetTOTPByUserID(ctx(), "u1", &verified)
		if err != nil || got == nil || !got.Verified {
			t.Fatalf("expected verified TOTP; got %+v err=%v", got, err)
		}
	}},
	// The replay counter (RFC 6238 §5.2). A backend that silently drops it,
	// or that lets it move BACKWARDS, re-opens a spent code to replay — so
	// both properties are pinned here rather than only in the MFA plugin.
	//
	// A write that does not advance the counter must be REPORTED as
	// ErrConflict. Two verifications of one code both read the old counter
	// before either writes it; the guarded write is the only place that can
	// tell the second one it lost, and a silent no-op let both succeed.
	{"last_used_step_advances_only", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateTOTP(ctx(), domain.NewTOTPSecret{
			ID: "t1", UserID: "u1", EncryptedSecret: "s", Verified: true, CreatedAt: now,
		})

		got, err := r.GetTOTPByUserID(ctx(), "u1", nil)
		if err != nil || got == nil {
			t.Fatalf("get totp: %+v err=%v", got, err)
		}
		if got.LastUsedStep != nil {
			t.Fatalf("a fresh secret must have no last-used step; got %d", *got.LastUsedStep)
		}

		if err := r.MarkTOTPUsed(ctx(), "t1", 100); err != nil {
			t.Fatalf("MarkTOTPUsed: %v", err)
		}
		got, err = r.GetTOTPByUserID(ctx(), "u1", nil)
		if err != nil || got == nil || got.LastUsedStep == nil || *got.LastUsedStep != 100 {
			t.Fatalf("expected last_used_step=100; got %+v err=%v", got, err)
		}

		if err := r.MarkTOTPUsed(ctx(), "t1", 100); !errors.Is(err, yautherr.ErrConflict) {
			t.Fatalf("MarkTOTPUsed(same step) = %v; want ErrConflict so the second verifier of one code is refused", err)
		}

		if err := r.MarkTOTPUsed(ctx(), "t1", 99); !errors.Is(err, yautherr.ErrConflict) {
			t.Fatalf("MarkTOTPUsed(older) = %v; want ErrConflict", err)
		}
		got, _ = r.GetTOTPByUserID(ctx(), "u1", nil)
		if got == nil || got.LastUsedStep == nil || *got.LastUsedStep != 100 {
			t.Fatalf("an older step rewound the replay counter: %+v", got)
		}

		if err := r.MarkTOTPUsed(ctx(), "t1", 101); err != nil {
			t.Fatalf("MarkTOTPUsed(newer): %v", err)
		}
		got, _ = r.GetTOTPByUserID(ctx(), "u1", nil)
		if got == nil || got.LastUsedStep == nil || *got.LastUsedStep != 101 {
			t.Fatalf("expected last_used_step=101; got %+v", got)
		}

		// A single guarded UPDATE cannot tell "row gone" from "already
		// advanced", and neither recorded the step, so both are a conflict.
		if err := r.MarkTOTPUsed(ctx(), "no-such-row", 1); !errors.Is(err, yautherr.ErrConflict) {
			t.Fatalf("MarkTOTPUsed on a missing row = %v; want ErrConflict", err)
		}
	}},
	// Enrolment seeds the counter with the step of the CONFIRMING code, so
	// that code cannot be turned around and replayed as a login.
	{"create_with_last_used_step", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		step := int64(4242)
		if err := r.CreateTOTP(ctx(), domain.NewTOTPSecret{
			ID: "t1", UserID: "u1", EncryptedSecret: "s", Verified: true,
			CreatedAt: nowUTC(), LastUsedStep: &step,
		}); err != nil {
			t.Fatalf("CreateTOTP: %v", err)
		}
		got, err := r.GetTOTPByUserID(ctx(), "u1", nil)
		if err != nil || got == nil || got.LastUsedStep == nil || *got.LastUsedStep != 4242 {
			t.Fatalf("expected the seeded last_used_step to round-trip; got %+v err=%v", got, err)
		}
	}},
}

// ----- backup codes -----

var backupCodeCases = []testCase{
	{"create_consume_single_use", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateBackupCode(ctx(), domain.NewBackupCode{
			ID: "b1", UserID: "u1", CodeHash: "h", Used: false, CreatedAt: now,
		})
		out, err := r.GetUnusedBackupCodesByUserID(ctx(), "u1")
		if err != nil || len(out) != 1 {
			t.Fatalf("expected 1 unused; got len=%d err=%v", len(out), err)
		}
		if err := r.MarkBackupCodeUsed(ctx(), "b1"); err != nil {
			t.Fatalf("MarkBackupCodeUsed: %v", err)
		}
		out, _ = r.GetUnusedBackupCodesByUserID(ctx(), "u1")
		if len(out) != 0 {
			t.Fatalf("expected 0 unused after mark; got %d", len(out))
		}
	}},
	{"delete_all_for_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateBackupCode(ctx(), domain.NewBackupCode{ID: "b1", UserID: "u1", CodeHash: "h1", CreatedAt: now})
		_ = r.CreateBackupCode(ctx(), domain.NewBackupCode{ID: "b2", UserID: "u1", CodeHash: "h2", CreatedAt: now})
		n, err := r.DeleteAllBackupCodesForUser(ctx(), "u1")
		if err != nil || n != 2 {
			t.Fatalf("expected n=2; got (%d, %v)", n, err)
		}
	}},
}

// ----- oauth accounts -----

var oauthAccountCases = []testCase{
	{"create_get_by_provider_and_id", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuthAccount(ctx(), domain.NewOAuthAccount{
			ID: "oa1", UserID: "u1", Provider: "google", ProviderUserID: "g123",
			CreatedAt: now, UpdatedAt: now,
		})
		got, err := r.GetOAuthAccountByProviderAndProviderUserID(ctx(), "google", "g123")
		if err != nil || got == nil || got.UserID != "u1" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"list_by_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuthAccount(ctx(), domain.NewOAuthAccount{
			ID: "oa1", UserID: "u1", Provider: "google", ProviderUserID: "g1", CreatedAt: now, UpdatedAt: now,
		})
		_ = r.CreateOAuthAccount(ctx(), domain.NewOAuthAccount{
			ID: "oa2", UserID: "u1", Provider: "github", ProviderUserID: "h1", CreatedAt: now, UpdatedAt: now,
		})
		out, err := r.GetOAuthAccountsByUserID(ctx(), "u1")
		if err != nil || len(out) != 2 {
			t.Fatalf("expected len=2; got %d err=%v", len(out), err)
		}
	}},
	{"delete_oauth_account", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuthAccount(ctx(), domain.NewOAuthAccount{
			ID: "oa1", UserID: "u1", Provider: "google", ProviderUserID: "g1", CreatedAt: now, UpdatedAt: now,
		})
		if err := r.DeleteOAuthAccount(ctx(), "oa1"); err != nil {
			t.Fatalf("DeleteOAuthAccount: %v", err)
		}
		got, err := r.GetOAuthAccountByProviderAndProviderUserID(ctx(), "google", "g1")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound; got (%+v, %v)", got, err)
		}
	}},
}

// ----- oauth states -----

var oauthStateCases = []testCase{
	{"create_consume_single_use", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuthState(ctx(), domain.NewOAuthState{
			State: "s1", Provider: "google", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.ConsumeOAuthState(ctx(), "s1")
		if err != nil || got == nil {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		got2, err := r.ConsumeOAuthState(ctx(), "s1")
		if got2 != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second consume: %+v err=%v", got2, err)
		}
	}},
	{"consume_expired_returns_not_found", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuthState(ctx(), domain.NewOAuthState{
			State: "expired", Provider: "google",
			ExpiresAt: now.Add(-time.Hour), CreatedAt: now.Add(-2 * time.Hour),
		})
		got, err := r.ConsumeOAuthState(ctx(), "expired")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expired consume: (%+v, %v); want (nil, ErrNotFound)", got, err)
		}
	}},
}

// ----- sso login states -----

// SSO login states (and OAuth states above) are bearer credentials for the
// login flow: whoever holds the token can complete the victim's login.
// Backends MUST therefore treat them as single-use secrets with a short TTL
// (the plugins mint them with a 10-minute expiry): consume deletes the row
// atomically, and expired rows never redeem.
var ssoLoginStateCases = []testCase{
	{"create_consume_single_use", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		if err := r.CreateSsoLoginState(ctx(), domain.NewSsoLoginState{
			State: "st1", ConnectionID: "conn1", Nonce: "n",
			PKCEVerifier: "v", RedirectURL: "https://app/cb",
			CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("CreateSsoLoginState: %v", err)
		}
		got, err := r.ConsumeSsoLoginState(ctx(), "st1")
		if err != nil || got == nil || got.ConnectionID != "conn1" {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		// Single-use: the row is gone after the first consume.
		got2, err := r.ConsumeSsoLoginState(ctx(), "st1")
		if got2 != nil || err != nil {
			t.Fatalf("second consume: (%+v, %v); want (nil, nil)", got2, err)
		}
	}},
	{"consume_expired_returns_nil", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		if err := r.CreateSsoLoginState(ctx(), domain.NewSsoLoginState{
			State: "st-exp", ConnectionID: "conn1", Nonce: "n",
			PKCEVerifier: "v", RedirectURL: "https://app/cb",
			CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
		}); err != nil {
			t.Fatalf("CreateSsoLoginState: %v", err)
		}
		got, err := r.ConsumeSsoLoginState(ctx(), "st-exp")
		if got != nil || err != nil {
			t.Fatalf("expired consume: (%+v, %v); want (nil, nil)", got, err)
		}
	}},
}

// ----- refresh tokens -----

var refreshTokenCases = []testCase{
	{"create_get_by_hash", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: "rt1", UserID: "u1", TokenHash: "h", FamilyID: "fam",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.GetRefreshTokenByHash(ctx(), "h")
		if err != nil || got == nil || got.UserID != "u1" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
		// A row written without a ClientID is first-party and MUST read
		// back as nil — the bearer plugin refuses any row that carries a
		// client, so a backend that invented one would lock out every
		// first-party refresh.
		if got.ClientID != nil {
			t.Fatalf("expected nil ClientID for a first-party row; got %q", *got.ClientID)
		}
	}},
	{"client_id_round_trips", func(t *testing.T, r repo.Repository) {
		// The refresh-token issuer discriminator: oauth2server stamps the
		// client it minted for, and both redeem paths compare against it.
		// It has to survive the round-trip through every backend or the
		// comparison silently degrades to "no client".
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		client := "third-party-app"
		if err := r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: "rt1", UserID: "u1", TokenHash: "h", FamilyID: "fam",
			ClientID:  &client,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateRefreshToken: %v", err)
		}
		got, err := r.GetRefreshTokenByHash(ctx(), "h")
		if err != nil || got == nil {
			t.Fatalf("GetRefreshTokenByHash: %+v err=%v", got, err)
		}
		if got.ClientID == nil || *got.ClientID != client {
			t.Fatalf("ClientID did not round-trip: %+v", got.ClientID)
		}
	}},
	{"scopes_round_trip", func(t *testing.T, r repo.Repository) {
		// The recorded grant. RFC 6749 §6 caps a refresh request at the
		// scopes the resource owner granted, and this row is the only place
		// that grant survives the authorization code being consumed. A
		// backend that drops it degrades every refresh to "grant not
		// recorded" and hands the ceiling back to the client's registration.
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		client := "third-party-app"
		if err := r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: "rt1", UserID: "u1", TokenHash: "h", FamilyID: "fam",
			ClientID:  &client,
			Scopes:    json.RawMessage(`["openid","read"]`),
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateRefreshToken: %v", err)
		}
		got, err := r.GetRefreshTokenByHash(ctx(), "h")
		if err != nil || got == nil {
			t.Fatalf("GetRefreshTokenByHash: %+v err=%v", got, err)
		}
		var scopes []string
		if err := json.Unmarshal(got.Scopes, &scopes); err != nil {
			t.Fatalf("Scopes did not round-trip as JSON: %q err=%v", got.Scopes, err)
		}
		if len(scopes) != 2 || scopes[0] != "openid" || scopes[1] != "read" {
			t.Fatalf("Scopes did not round-trip: %v", scopes)
		}

		// An EMPTY grant must stay distinguishable from an unrecorded one:
		// collapsing "[]" to nil would let a zero-scope grant fall back to
		// the client's registered scopes on the next refresh.
		if err := r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: "rt2", UserID: "u1", TokenHash: "h2", FamilyID: "fam",
			ClientID:  &client,
			Scopes:    json.RawMessage(`[]`),
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateRefreshToken (empty scopes): %v", err)
		}
		got2, err := r.GetRefreshTokenByHash(ctx(), "h2")
		if err != nil || got2 == nil {
			t.Fatalf("GetRefreshTokenByHash: %+v err=%v", got2, err)
		}
		var empty []string
		if err := json.Unmarshal(got2.Scopes, &empty); err != nil || empty == nil {
			t.Fatalf("empty grant must read back as an empty JSON array, got %q err=%v", got2.Scopes, err)
		}
		if len(empty) != 0 {
			t.Fatalf("empty grant grew scopes: %v", empty)
		}

		// A first-party (bearer) row records no grant at all and must read
		// back nil, not "[]" — that is what tells oauth2server the grant was
		// never recorded.
		if err := r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: "rt3", UserID: "u1", TokenHash: "h3", FamilyID: "fam",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateRefreshToken (no scopes): %v", err)
		}
		got3, err := r.GetRefreshTokenByHash(ctx(), "h3")
		if err != nil || got3 == nil {
			t.Fatalf("GetRefreshTokenByHash: %+v err=%v", got3, err)
		}
		if len(got3.Scopes) != 0 {
			t.Fatalf("expected no recorded grant, got %q", got3.Scopes)
		}
	}},
	{"revoke_token", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateRefreshToken(ctx(), domain.NewRefreshToken{
			ID: "rt1", UserID: "u1", TokenHash: "h", FamilyID: "fam",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		if err := r.RevokeRefreshToken(ctx(), "rt1"); err != nil {
			t.Fatalf("RevokeRefreshToken: %v", err)
		}
		got, _ := r.GetRefreshTokenByHash(ctx(), "h")
		if got == nil || !got.Revoked {
			t.Fatalf("expected revoked=true; got %+v", got)
		}
		// RevokeRefreshToken is a compare-and-swap, not an idempotent write:
		// revoking an already-revoked row must affect nothing and say so. That
		// is what lets a rotation which lost a race against a concurrent use of
		// the same token detect the collision and trip reuse detection instead
		// of forking the family. Any implementation of this interface owes the
		// callers in plugins/bearer and plugins/oauth2server that signal.
		if err := r.RevokeRefreshToken(ctx(), "rt1"); !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second RevokeRefreshToken must report ErrNotFound (compare-and-swap); got %v", err)
		}
	}},
	{"revoke_family", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateRefreshToken(ctx(), domain.NewRefreshToken{ID: "rt1", UserID: "u1", TokenHash: "h1", FamilyID: "fam", ExpiresAt: now.Add(time.Hour), CreatedAt: now})
		_ = r.CreateRefreshToken(ctx(), domain.NewRefreshToken{ID: "rt2", UserID: "u1", TokenHash: "h2", FamilyID: "fam", ExpiresAt: now.Add(time.Hour), CreatedAt: now})
		_ = r.CreateRefreshToken(ctx(), domain.NewRefreshToken{ID: "rt3", UserID: "u1", TokenHash: "h3", FamilyID: "other", ExpiresAt: now.Add(time.Hour), CreatedAt: now})
		n, err := r.RevokeRefreshTokenFamily(ctx(), "fam")
		if err != nil || n != 2 {
			t.Fatalf("expected n=2; got (%d, %v)", n, err)
		}
		other, _ := r.GetRefreshTokenByHash(ctx(), "h3")
		if other == nil || other.Revoked {
			t.Fatalf("other family should not be revoked: %+v", other)
		}
	}},
}

// ----- api keys -----

// strRef is a tiny helper for &"literal" in the test rows below.
func strRef(s string) *string { return &s }

var apiKeyCases = []testCase{
	{"create_get_by_prefix", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", UserID: strRef("u1"), KeyPrefix: "pre_abc", KeyHash: "hash",
			Name: "default", Scopes: json.RawMessage(`[]`), CreatedAt: now,
			CreatedByUserID: "u1",
		})
		got, err := r.GetAPIKeyByPrefix(ctx(), "pre_abc")
		if err != nil || got == nil || got.UserID == nil || *got.UserID != "u1" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"get_by_prefix_not_found", func(t *testing.T, r repo.Repository) {
		got, err := r.GetAPIKeyByPrefix(ctx(), "missing")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"update_last_used", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", UserID: strRef("u1"), KeyPrefix: "p1", KeyHash: "h", Name: "n", CreatedAt: now,
			CreatedByUserID: "u1",
		})
		t1 := now.Add(time.Minute)
		if err := r.UpdateAPIKeyLastUsed(ctx(), "k1", t1); err != nil {
			t.Fatalf("UpdateAPIKeyLastUsed: %v", err)
		}
		got, _ := r.GetAPIKeyByPrefix(ctx(), "p1")
		if got == nil || got.LastUsedAt == nil || !got.LastUsedAt.Equal(t1) {
			t.Fatalf("last_used_at not set: %+v", got)
		}
	}},
	{"delete_api_key", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", UserID: strRef("u1"), KeyPrefix: "p1", KeyHash: "h", Name: "n", CreatedAt: now,
			CreatedByUserID: "u1",
		})
		if err := r.DeleteAPIKey(ctx(), "k1"); err != nil {
			t.Fatalf("DeleteAPIKey: %v", err)
		}
		got, err := r.GetAPIKeyByPrefix(ctx(), "p1")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	// --- yauth #91 / yauth-go #19 — org-scoped API keys (service accounts) ---
	{"reject_no_owner", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		err := r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", KeyPrefix: "p1", KeyHash: "h", Name: "n",
			CreatedAt: nowUTC(), CreatedByUserID: "u1",
		})
		if !errors.Is(err, yautherr.ErrInvalidRequest) {
			t.Fatalf("expected ErrInvalidRequest for no-owner row; got %v", err)
		}
	}},
	{"reject_both_owners", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		_, _ = r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme",
			CreatedAt: nowUTC(), UpdatedAt: nowUTC(),
		})
		err := r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", UserID: strRef("u1"), OrganizationID: strRef("o1"),
			KeyPrefix: "p1", KeyHash: "h", Name: "n",
			CreatedAt: nowUTC(), CreatedByUserID: "u1",
		})
		if !errors.Is(err, yautherr.ErrInvalidRequest) {
			t.Fatalf("expected ErrInvalidRequest for two-owner row; got %v", err)
		}
	}},
	{"create_org_key_and_list", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		_, _ = r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme",
			CreatedAt: nowUTC(), UpdatedAt: nowUTC(),
		})
		role := "admin"
		now := nowUTC()
		err := r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", OrganizationID: strRef("o1"),
			KeyPrefix: "p1", KeyHash: "h", Name: "ci-runner",
			Scopes:    json.RawMessage(`["scim:write"]`),
			Role:      &role,
			CreatedAt: now, CreatedByUserID: "u1",
		})
		if err != nil {
			t.Fatalf("CreateAPIKey org-scoped: %v", err)
		}
		// List by org returns it.
		got, err := r.ListAPIKeysByOrgID(ctx(), "o1")
		if err != nil || len(got) != 1 {
			t.Fatalf("ListAPIKeysByOrgID = %+v err=%v", got, err)
		}
		if got[0].OrganizationID == nil || *got[0].OrganizationID != "o1" {
			t.Fatalf("org id mismatch: %+v", got[0])
		}
		if got[0].Role == nil || *got[0].Role != "admin" {
			t.Fatalf("role mismatch: %+v", got[0])
		}
		if got[0].CreatedByUserID != "u1" {
			t.Fatalf("created_by mismatch: %+v", got[0])
		}
		// List by user does NOT return it (org-scoped, not user-scoped).
		userKeys, _ := r.ListAPIKeysByUserID(ctx(), "u1")
		if len(userKeys) != 0 {
			t.Fatalf("user list should not include org-scoped keys; got %+v", userKeys)
		}
		// GetAPIKeyByIDAndOrg succeeds.
		one, err := r.GetAPIKeyByIDAndOrg(ctx(), "k1", "o1")
		if err != nil || one == nil {
			t.Fatalf("GetAPIKeyByIDAndOrg: %+v err=%v", one, err)
		}
		// Wrong org returns not found.
		_, err = r.GetAPIKeyByIDAndOrg(ctx(), "k1", "o2")
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for wrong org; got %v", err)
		}
		// GetAPIKeyByIDAndUser refuses org-scoped row.
		_, err = r.GetAPIKeyByIDAndUser(ctx(), "k1", "u1")
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("user-scoped lookup must not return org-scoped row; got %v", err)
		}
	}},
	{"set_api_key_expiry", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		_, _ = r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme",
			CreatedAt: nowUTC(), UpdatedAt: nowUTC(),
		})
		now := nowUTC()
		_ = r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", OrganizationID: strRef("o1"),
			KeyPrefix: "p1", KeyHash: "h", Name: "n",
			CreatedAt: now, CreatedByUserID: "u1",
		})
		future := now.Add(48 * time.Hour)
		if err := r.SetAPIKeyExpiry(ctx(), "k1", &future); err != nil {
			t.Fatalf("SetAPIKeyExpiry: %v", err)
		}
		got, _ := r.GetAPIKeyByPrefix(ctx(), "p1")
		if got == nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(future) {
			t.Fatalf("expires_at not set: %+v", got)
		}
		// SetAPIKeyExpiry on missing id returns ErrNotFound.
		if err := r.SetAPIKeyExpiry(ctx(), "nope", &future); !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound; got %v", err)
		}
	}},
	{"delete_organization_cascades_keys", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		_, _ = r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme",
			CreatedAt: nowUTC(), UpdatedAt: nowUTC(),
		})
		_ = r.CreateAPIKey(ctx(), domain.NewAPIKey{
			ID: "k1", OrganizationID: strRef("o1"),
			KeyPrefix: "p1", KeyHash: "h", Name: "n",
			CreatedAt: nowUTC(), CreatedByUserID: "u1",
		})
		if err := r.DeleteOrganization(ctx(), "o1"); err != nil {
			t.Fatalf("DeleteOrganization: %v", err)
		}
		got, err := r.GetAPIKeyByPrefix(ctx(), "p1")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected key purged after org delete; got %+v err=%v", got, err)
		}
	}},
}

// ----- oauth2 clients -----

var oauth2ClientCases = []testCase{
	{"create_get_by_client_id", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_abc",
			RedirectURIs:     json.RawMessage(`["http://a"]`),
			GrantTypes:       json.RawMessage(`["authorization_code"]`),
			Scopes:           json.RawMessage(`["read"]`),
			CreatedAt:        now,
			InitiateLoginURI: ptr("https://app.example.com/launch"),
			ClientURI:        ptr("https://app.example.com"),
			LogoURI:          ptr("https://app.example.com/logo.png"),
		})
		got, err := r.GetOAuth2ClientByClientID(ctx(), "client_abc")
		if err != nil || got == nil || got.ClientID != "client_abc" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
		if got.InitiateLoginURI == nil || *got.InitiateLoginURI != "https://app.example.com/launch" {
			t.Fatalf("initiate_login_uri round-trip: got %v", got.InitiateLoginURI)
		}
		if got.ClientURI == nil || *got.ClientURI != "https://app.example.com" {
			t.Fatalf("client_uri round-trip: got %v", got.ClientURI)
		}
		if got.LogoURI == nil || *got.LogoURI != "https://app.example.com/logo.png" {
			t.Fatalf("logo_uri round-trip: got %v", got.LogoURI)
		}
	}},
	{"create_persists_enforce_group_assignment", func(t *testing.T, r repo.Repository) {
		// Regression: the pgx INSERT used to omit the column, silently storing
		// false for clients created with enforcement on (PATCH path was fine).
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_enforced",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt:              now,
			EnforceGroupAssignment: true,
		})
		got, err := r.GetOAuth2ClientByClientID(ctx(), "client_enforced")
		if err != nil || got == nil {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
		if !got.EnforceGroupAssignment {
			t.Fatalf("enforce_group_assignment not persisted on create")
		}
	}},
	{"launch_metadata_nil_by_default", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_bare",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		got, err := r.GetOAuth2ClientByClientID(ctx(), "client_bare")
		if err != nil || got == nil {
			t.Fatalf("get: %+v err=%v", got, err)
		}
		if got.InitiateLoginURI != nil || got.ClientURI != nil || got.LogoURI != nil {
			t.Fatalf("expected nil launch metadata; got %+v / %+v / %+v", got.InitiateLoginURI, got.ClientURI, got.LogoURI)
		}
	}},
	{"set_launch_metadata", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_lm",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		ok, err := r.SetOAuth2ClientLaunchMetadata(ctx(), "client_lm",
			ptr("https://x.example.com/login"), ptr("https://x.example.com"), ptr("https://x.example.com/i.png"))
		if err != nil || !ok {
			t.Fatalf("set: ok=%v err=%v", ok, err)
		}
		got, _ := r.GetOAuth2ClientByClientID(ctx(), "client_lm")
		if got == nil || got.InitiateLoginURI == nil || *got.InitiateLoginURI != "https://x.example.com/login" {
			t.Fatalf("after set: %+v", got)
		}
		// Clearing: nil values null out the columns.
		ok, err = r.SetOAuth2ClientLaunchMetadata(ctx(), "client_lm", nil, nil, nil)
		if err != nil || !ok {
			t.Fatalf("clear: ok=%v err=%v", ok, err)
		}
		got, _ = r.GetOAuth2ClientByClientID(ctx(), "client_lm")
		if got == nil || got.InitiateLoginURI != nil || got.ClientURI != nil || got.LogoURI != nil {
			t.Fatalf("expected cleared; got %+v", got)
		}
		// Unknown client → ok=false.
		ok, err = r.SetOAuth2ClientLaunchMetadata(ctx(), "nope", ptr("https://y/z"), nil, nil)
		if err != nil || ok {
			t.Fatalf("unknown client: ok=%v err=%v", ok, err)
		}
	}},
	{"launch_metadata_is_vetted_only_when_created_so_or_set_by_an_admin", func(t *testing.T, r repo.Repository) {
		for _, c := range []struct {
			clientID string
			vetted   bool
		}{{"client_vetted", true}, {"client_unvetted", false}} {
			_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
				ID: c.clientID, ClientID: c.clientID,
				RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
				CreatedAt: nowUTC(), LogoURI: ptr("https://x.example.com/i.png"),
				LaunchMetadataVetted: c.vetted,
			})
			got, err := r.GetOAuth2ClientByClientID(ctx(), c.clientID)
			if err != nil || got == nil || got.LaunchMetadataVetted != c.vetted {
				t.Fatalf("%s: vetted round-trip: %+v err=%v", c.clientID, got, err)
			}
		}
		if ok, err := r.SetOAuth2ClientLaunchMetadata(ctx(), "client_unvetted", nil, nil, ptr("https://x.example.com/j.png")); err != nil || !ok {
			t.Fatalf("set: ok=%v err=%v", ok, err)
		}
		got, _ := r.GetOAuth2ClientByClientID(ctx(), "client_unvetted")
		if got == nil || !got.LaunchMetadataVetted {
			t.Fatalf("setting launch metadata did not vet it: %+v", got)
		}
	}},
	{"set_redirect_uris_and_scopes", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_rs",
			RedirectURIs: json.RawMessage(`["https://a.example/cb"]`),
			GrantTypes:   json.RawMessage(`["authorization_code"]`),
			Scopes:       json.RawMessage(`["openid","read"]`),
			CreatedAt:    now,
		})
		decode := func(raw json.RawMessage) []string {
			var out []string
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatalf("decode %s: %v", raw, err)
			}
			return out
		}
		check := func(step string, wantRedirects, wantScopes []string) {
			t.Helper()
			got, err := r.GetOAuth2ClientByClientID(ctx(), "client_rs")
			if err != nil || got == nil {
				t.Fatalf("%s: get: %+v err=%v", step, got, err)
			}
			if gr := decode(got.RedirectURIs); !slices.Equal(gr, wantRedirects) {
				t.Fatalf("%s: redirect_uris = %v, want %v", step, gr, wantRedirects)
			}
			if gs := decode(got.Scopes); !slices.Equal(gs, wantScopes) {
				t.Fatalf("%s: scopes = %v, want %v", step, gs, wantScopes)
			}
		}

		ok, err := r.SetOAuth2ClientRedirectURIsAndScopes(ctx(), "client_rs", json.RawMessage(`["https://b.example/cb"]`), nil)
		if err != nil || !ok {
			t.Fatalf("set redirect_uris: ok=%v err=%v", ok, err)
		}
		check("redirect_uris only", []string{"https://b.example/cb"}, []string{"openid", "read"})

		ok, err = r.SetOAuth2ClientRedirectURIsAndScopes(ctx(), "client_rs", nil, json.RawMessage(`["openid"]`))
		if err != nil || !ok {
			t.Fatalf("set scopes: ok=%v err=%v", ok, err)
		}
		check("scopes only", []string{"https://b.example/cb"}, []string{"openid"})

		ok, err = r.SetOAuth2ClientRedirectURIsAndScopes(ctx(), "client_rs", json.RawMessage(`[]`), json.RawMessage(`["openid","write"]`))
		if err != nil || !ok {
			t.Fatalf("set both: ok=%v err=%v", ok, err)
		}
		check("both", []string{}, []string{"openid", "write"})

		ok, err = r.SetOAuth2ClientRedirectURIsAndScopes(ctx(), "client_rs", nil, nil)
		if err != nil || !ok {
			t.Fatalf("set neither: ok=%v err=%v", ok, err)
		}
		check("neither", []string{}, []string{"openid", "write"})

		ok, err = r.SetOAuth2ClientRedirectURIsAndScopes(ctx(), "nope", json.RawMessage(`["https://c.example/cb"]`), nil)
		if err != nil || ok {
			t.Fatalf("unknown client: ok=%v err=%v", ok, err)
		}
	}},
	{"rotate_secret_replaces_only_a_confidential_registered_clients_secret", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_conf", ClientSecretHash: ptr("old-hash"),
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`["client_credentials"]`),
			Scopes: json.RawMessage(`["read"]`), CreatedAt: now,
		})
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c2", ClientID: "client_pub", IsPublic: true,
			RedirectURIs: json.RawMessage(`["https://a.example/cb"]`), GrantTypes: json.RawMessage(`["authorization_code"]`),
			Scopes: json.RawMessage(`["openid"]`), CreatedAt: now,
		})
		confidentialDocument := documentClient("doc-1", "Example App", now)
		confidentialDocument.IsPublic = false
		confidentialDocument.TokenEndpointAuthMethod = ptr("private_key_jwt")
		if _, err := r.UpsertMetadataDocumentClient(ctx(), confidentialDocument); err != nil {
			t.Fatalf("upsert document client: %v", err)
		}

		ok, err := r.RotateOAuth2ClientSecret(ctx(), "client_conf", "new-hash")
		if err != nil || !ok {
			t.Fatalf("rotate confidential: ok=%v err=%v", ok, err)
		}
		if got, _ := r.GetOAuth2ClientByClientID(ctx(), "client_conf"); got.ClientSecretHash == nil || *got.ClientSecretHash != "new-hash" {
			t.Fatalf("secret hash after rotation = %v", got.ClientSecretHash)
		}
		for _, id := range []string{"client_pub", documentClientID, "nope"} {
			ok, err := r.RotateOAuth2ClientSecret(ctx(), id, "sneaky-hash")
			if err != nil || ok {
				t.Fatalf("rotate %s: ok=%v err=%v, want false", id, ok, err)
			}
			if got, err := r.GetOAuth2ClientByClientID(ctx(), id); err == nil && got.ClientSecretHash != nil {
				t.Fatalf("rotate %s gave it a secret hash", id)
			}
		}
	}},
	{"set_name_renames_and_clears_a_registered_client_only", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_named", ClientName: ptr("Before"),
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`["client_credentials"]`),
			Scopes: json.RawMessage(`["read"]`), CreatedAt: now,
		})
		if _, err := r.UpsertMetadataDocumentClient(ctx(), documentClient("doc-1", "Example App", now)); err != nil {
			t.Fatalf("upsert document client: %v", err)
		}

		ok, err := r.SetOAuth2ClientName(ctx(), "client_named", ptr("After"))
		if err != nil || !ok {
			t.Fatalf("rename: ok=%v err=%v", ok, err)
		}
		if got, _ := r.GetOAuth2ClientByClientID(ctx(), "client_named"); got.ClientName == nil || *got.ClientName != "After" {
			t.Fatalf("name after rename = %v", got.ClientName)
		}
		ok, err = r.SetOAuth2ClientName(ctx(), "client_named", nil)
		if err != nil || !ok {
			t.Fatalf("clear: ok=%v err=%v", ok, err)
		}
		if got, _ := r.GetOAuth2ClientByClientID(ctx(), "client_named"); got.ClientName != nil {
			t.Fatalf("name after clear = %q", *got.ClientName)
		}
		for _, id := range []string{documentClientID, "nope"} {
			ok, err := r.SetOAuth2ClientName(ctx(), id, ptr("Renamed"))
			if err != nil || ok {
				t.Fatalf("rename %s: ok=%v err=%v, want false", id, ok, err)
			}
		}
		if got, _ := r.GetOAuth2ClientByClientID(ctx(), documentClientID); *got.ClientName != "Example App" {
			t.Fatalf("document client renamed to %q", *got.ClientName)
		}
	}},
	{"set_banned_clears", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_abc",
			RedirectURIs: json.RawMessage(`["http://a"]`),
			GrantTypes:   json.RawMessage(`[]`),
			Scopes:       json.RawMessage(`[]`),
			CreatedAt:    now,
		})
		ok, err := r.SetOAuth2ClientBanned(ctx(), "client_abc", &now, ptr("abuse"))
		if err != nil || !ok {
			t.Fatalf("expected ok=true; got (%v, %v)", ok, err)
		}
		got, _ := r.GetOAuth2ClientByClientID(ctx(), "client_abc")
		if got == nil || got.BannedAt == nil {
			t.Fatalf("expected banned; got %+v", got)
		}
		ok, err = r.SetOAuth2ClientBanned(ctx(), "client_abc", nil, nil)
		if err != nil || !ok {
			t.Fatalf("expected ok=true; got (%v, %v)", ok, err)
		}
		got, _ = r.GetOAuth2ClientByClientID(ctx(), "client_abc")
		if got == nil || got.BannedAt != nil {
			t.Fatalf("expected unbanned; got %+v", got)
		}
	}},
	{"list_banned", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "client_a",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_, _ = r.SetOAuth2ClientBanned(ctx(), "client_a", &now, ptr("x"))
		out, err := r.ListBannedOAuth2Clients(ctx())
		if err != nil || len(out) != 1 {
			t.Fatalf("expected 1 banned; got len=%d err=%v", len(out), err)
		}
	}},
	{"purge_stale_dynamic_clients", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		old := now.Add(-48 * time.Hour)
		mk := func(id, clientID string, dynamic bool, created time.Time) {
			_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
				ID: id, ClientID: clientID, IsPublic: true,
				RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
				CreatedAt: created, DynamicallyRegistered: dynamic,
			})
		}
		// Stale DCR client (old, never used) → swept.
		mk("c_stale", "stale", true, old)
		// Admin-provisioned client, equally old → MUST survive (not dynamic).
		mk("c_admin", "admin", false, old)
		// DCR client recently touched → MUST survive.
		mk("c_fresh", "fresh", true, old)
		if err := r.TouchOAuth2ClientLastUsed(ctx(), "fresh", now); err != nil {
			t.Fatalf("touch: %v", err)
		}
		// A dependent consent on the stale client must be cascaded.
		mustCreateUser(t, r, "u_ps", "ps@example.com")
		_ = r.CreateConsent(ctx(), domain.NewConsent{ID: "cons_stale", UserID: "u_ps", ClientID: "stale", Scopes: json.RawMessage(`["openid"]`), CreatedAt: old})

		cutoff := now.Add(-1 * time.Hour)
		swept, err := r.PurgeStaleDynamicClients(ctx(), cutoff)
		if err != nil {
			t.Fatalf("purge: %v", err)
		}
		if len(swept) != 1 || swept[0] != "stale" {
			t.Fatalf("expected swept=[stale]; got %v", swept)
		}
		if got, _ := r.GetOAuth2ClientByClientID(ctx(), "stale"); got != nil {
			t.Fatalf("stale client should be purged; got %+v", got)
		}
		if got, _ := r.GetOAuth2ClientByClientID(ctx(), "admin"); got == nil {
			t.Fatalf("admin-provisioned client must survive the sweep")
		}
		if got, _ := r.GetOAuth2ClientByClientID(ctx(), "fresh"); got == nil {
			t.Fatalf("recently-used DCR client must survive the sweep")
		}
		if got, _ := r.GetConsentByUserAndClient(ctx(), "u_ps", "stale"); got != nil {
			t.Fatalf("stale client's consent should be cascaded; got %+v", got)
		}
	}},
}

// ----- authorization codes -----

var authorizationCodeCases = []testCase{
	{"create_consume_single_use", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "cli",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_ = r.CreateAuthorizationCode(ctx(), domain.NewAuthorizationCode{
			ID: "ac1", CodeHash: "ch", ClientID: "cli", UserID: "u1",
			Scopes: json.RawMessage(`[]`), RedirectURI: "http://x",
			CodeChallenge: "cc", CodeChallengeMethod: "S256",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.ConsumeAuthorizationCode(ctx(), "ch")
		if err != nil || got == nil {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		got2, err := r.ConsumeAuthorizationCode(ctx(), "ch")
		if got2 != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second consume: %+v err=%v", got2, err)
		}
	}},
	{"get_by_hash_used_returns_not_found", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "cli",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_ = r.CreateAuthorizationCode(ctx(), domain.NewAuthorizationCode{
			ID: "ac1", CodeHash: "ch", ClientID: "cli", UserID: "u1",
			Scopes: json.RawMessage(`[]`), RedirectURI: "http://x",
			CodeChallenge: "cc", CodeChallengeMethod: "S256",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		_, _ = r.ConsumeAuthorizationCode(ctx(), "ch")
		got, err := r.GetAuthorizationCodeByHash(ctx(), "ch")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"get_used_by_hash_finds_only_spent_codes", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "cli",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_ = r.CreateAuthorizationCode(ctx(), domain.NewAuthorizationCode{
			ID: "ac1", CodeHash: "ch", ClientID: "cli", UserID: "u1",
			Scopes: json.RawMessage(`[]`), RedirectURI: "http://x",
			CodeChallenge: "cc", CodeChallengeMethod: "S256",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		if got, err := r.GetUsedAuthorizationCodeByHash(ctx(), "ch"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("unused code: expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
		if got, err := r.GetUsedAuthorizationCodeByHash(ctx(), "unknown"); got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("unknown code: expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
		if _, err := r.ConsumeAuthorizationCode(ctx(), "ch"); err != nil {
			t.Fatalf("consume: %v", err)
		}
		got, err := r.GetUsedAuthorizationCodeByHash(ctx(), "ch")
		if err != nil || got == nil || got.ID != "ac1" || !got.Used {
			t.Fatalf("spent code: expected ac1 marked used; got (%+v, %v)", got, err)
		}
	}},
}

// ----- consents -----

var consentCases = []testCase{
	{"create_get_update", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateConsent(ctx(), domain.NewConsent{
			ID: "co1", UserID: "u1", ClientID: "cli",
			Scopes: json.RawMessage(`["read"]`), CreatedAt: now,
		})
		got, err := r.GetConsentByUserAndClient(ctx(), "u1", "cli")
		if err != nil || got == nil || got.ClientID != "cli" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
		if err := r.UpdateConsentScopes(ctx(), "co1", []byte(`["read","write"]`)); err != nil {
			t.Fatalf("UpdateConsentScopes: %v", err)
		}
		got, _ = r.GetConsentByUserAndClient(ctx(), "u1", "cli")
		if got == nil || string(got.Scopes) != `["read","write"]` {
			t.Fatalf("scopes not updated: %+v", got)
		}
	}},
	{"delete_consents_by_user_removes_only_that_users_grants", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		now := nowUTC()
		for _, c := range []domain.NewConsent{
			{ID: "co1", UserID: "u1", ClientID: "cli-a", Scopes: json.RawMessage(`["read"]`), CreatedAt: now},
			{ID: "co2", UserID: "u1", ClientID: "cli-b", Scopes: json.RawMessage(`["read"]`), CreatedAt: now},
			{ID: "co3", UserID: "u2", ClientID: "cli-a", Scopes: json.RawMessage(`["read"]`), CreatedAt: now},
		} {
			if err := r.CreateConsent(ctx(), c); err != nil {
				t.Fatalf("CreateConsent(%s): %v", c.ID, err)
			}
		}
		n, err := r.DeleteConsentsByUserID(ctx(), "u1")
		if err != nil || n != 2 {
			t.Fatalf("DeleteConsentsByUserID = (%d, %v); want (2, nil)", n, err)
		}
		if cs, err := r.ListConsentsByUserID(ctx(), "u1"); err != nil || len(cs) != 0 {
			t.Fatalf("u1 consents after delete = %v (err %v); want none", cs, err)
		}
		if cs, err := r.ListConsentsByUserID(ctx(), "u2"); err != nil || len(cs) != 1 {
			t.Fatalf("another user's consent must survive; got %v (err %v)", cs, err)
		}
		if n, err := r.DeleteConsentsByUserID(ctx(), "u1"); err != nil || n != 0 {
			t.Fatalf("second DeleteConsentsByUserID = (%d, %v); want (0, nil)", n, err)
		}
	}},
}

// ----- device codes -----

var deviceCodeCases = []testCase{
	{"create_get_by_user_code_pending", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "cli",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_ = r.CreateDeviceCode(ctx(), domain.NewDeviceCode{
			ID: "d1", DeviceCodeHash: "dh", UserCode: "ABCD-1234",
			ClientID: "cli", Scopes: json.RawMessage(`[]`),
			Status: "pending", Interval: 5,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.GetDeviceCodeByUserCodePending(ctx(), "ABCD-1234")
		if err != nil || got == nil {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"update_status_and_get_by_hash", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "cli",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_ = r.CreateDeviceCode(ctx(), domain.NewDeviceCode{
			ID: "d1", DeviceCodeHash: "dh", UserCode: "WXYZ-5678",
			ClientID: "cli", Scopes: json.RawMessage(`[]`),
			Status: "pending", Interval: 5,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		uid := "u1"
		if err := r.UpdateDeviceCodeStatus(ctx(), "d1", "approved", &uid); err != nil {
			t.Fatalf("UpdateDeviceCodeStatus: %v", err)
		}
		got, err := r.GetDeviceCodeByDeviceCodeHash(ctx(), "dh")
		if err != nil || got == nil || got.Status != "approved" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"update_status_cas_guarded", func(t *testing.T, r repo.Repository) {
		// Device-code status transitions are compare-and-swap on
		// status='pending' (plus approved→consumed for redemption).
		// Terminal states are final: a consumed/denied code must never
		// flip back to approved, and concurrent approvals must not
		// last-writer-win on user_id — the loser gets ErrNotFound.
		mustCreateUser(t, r, "u1", "alice@example.com")
		mustCreateUser(t, r, "u2", "bob@example.com")
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "cli",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_ = r.CreateDeviceCode(ctx(), domain.NewDeviceCode{
			ID: "d1", DeviceCodeHash: "dh1", UserCode: "AAAA-1111",
			ClientID: "cli", Scopes: json.RawMessage(`[]`),
			Status: "pending", Interval: 5,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		_ = r.CreateDeviceCode(ctx(), domain.NewDeviceCode{
			ID: "d2", DeviceCodeHash: "dh2", UserCode: "BBBB-2222",
			ClientID: "cli", Scopes: json.RawMessage(`[]`),
			Status: "pending", Interval: 5,
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		u1, u2 := "u1", "u2"
		if err := r.UpdateDeviceCodeStatus(ctx(), "d1", "approved", &u1); err != nil {
			t.Fatalf("pending->approved: %v", err)
		}
		// approved->consumed is the redemption leg and must keep working.
		if err := r.UpdateDeviceCodeStatus(ctx(), "d1", "consumed", &u1); err != nil {
			t.Fatalf("approved->consumed: %v", err)
		}
		// Terminal states never leave: consumed must not flip to approved.
		if err := r.UpdateDeviceCodeStatus(ctx(), "d1", "approved", &u2); !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("consumed->approved: got %v, want ErrNotFound", err)
		}
		if got, _ := r.GetDeviceCodeByDeviceCodeHash(ctx(), "dh1"); got == nil || got.Status != "consumed" || got.UserID == nil || *got.UserID != "u1" {
			t.Fatalf("losing transition clobbered the row: %+v", got)
		}
		// pending->denied is allowed; denied is terminal too.
		if err := r.UpdateDeviceCodeStatus(ctx(), "d2", "denied", nil); err != nil {
			t.Fatalf("pending->denied: %v", err)
		}
		if err := r.UpdateDeviceCodeStatus(ctx(), "d2", "approved", &u2); !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("denied->approved: got %v, want ErrNotFound", err)
		}
		// Unknown ids still report not-found.
		if err := r.UpdateDeviceCodeStatus(ctx(), "missing", "approved", &u1); !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("missing id: got %v, want ErrNotFound", err)
		}
	}},
}

// ----- oidc nonces -----

var oidcNonceCases = []testCase{
	{"create_get_by_hash", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateOAuth2Client(ctx(), domain.NewOAuth2Client{
			ID: "c1", ClientID: "cli",
			RedirectURIs: json.RawMessage(`[]`), GrantTypes: json.RawMessage(`[]`), Scopes: json.RawMessage(`[]`),
			CreatedAt: now,
		})
		_ = r.CreateAuthorizationCode(ctx(), domain.NewAuthorizationCode{
			ID: "ac1", CodeHash: "ch", ClientID: "cli", UserID: "u1",
			Scopes: json.RawMessage(`[]`), RedirectURI: "http://x",
			CodeChallenge: "cc", CodeChallengeMethod: "S256",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		_ = r.CreateOIDCNonce(ctx(), domain.NewOIDCNonce{
			ID: "n1", NonceHash: "nh", AuthorizationCodeID: "ac1", CreatedAt: now,
		})
		got, err := r.GetOIDCNonceByHash(ctx(), "nh")
		if err != nil || got == nil {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
		if err := r.DeleteOIDCNonce(ctx(), "n1"); err != nil {
			t.Fatalf("DeleteOIDCNonce: %v", err)
		}
		got, err = r.GetOIDCNonceByHash(ctx(), "nh")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
}

// ----- account locks -----

var accountLockCases = []testCase{
	{"create_get_increment", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		if _, err := r.CreateAccountLock(ctx(), domain.NewAccountLock{
			ID: "l1", UserID: "u1", FailedCount: 0, LockCount: 0, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateAccountLock: %v", err)
		}
		got, err := r.GetAccountLockByUserID(ctx(), "u1")
		if err != nil || got == nil || got.FailedCount != 0 {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
		// The returned count is the POST-increment value: the lockout
		// plugin decides the threshold from it, so a backend that
		// answered with the pre-increment value would never lock.
		n, err := r.IncrementAccountLockFailedCount(ctx(), "l1", now.Add(time.Second))
		if err != nil {
			t.Fatalf("Increment: %v", err)
		}
		if n != 1 {
			t.Fatalf("Increment returned %d; want the post-increment count 1", n)
		}
		got, _ = r.GetAccountLockByUserID(ctx(), "u1")
		if got == nil || got.FailedCount != 1 {
			t.Fatalf("expected FailedCount=1; got %+v", got)
		}
		if n, err = r.IncrementAccountLockFailedCount(ctx(), "l1", now.Add(2*time.Second)); err != nil || n != 2 {
			t.Fatalf("second Increment = (%d, %v); want (2, nil)", n, err)
		}
	}},
	{"increment_is_atomic_under_concurrency", func(t *testing.T, r repo.Repository) {
		// N parallel increments must hand out N DISTINCT counts, 1..N.
		// The lockout threshold is decided from this value, so two
		// callers seeing the same number means one failed attempt was
		// invisible to the policy.
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		if _, err := r.CreateAccountLock(ctx(), domain.NewAccountLock{
			ID: "l1", UserID: "u1", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateAccountLock: %v", err)
		}

		const n = 16
		var wg sync.WaitGroup
		seen := make([]int, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				c, err := r.IncrementAccountLockFailedCount(ctx(), "l1", now)
				if err != nil {
					t.Errorf("Increment: %v", err)
					return
				}
				seen[i] = c
			}(i)
		}
		wg.Wait()

		distinct := map[int]bool{}
		for _, c := range seen {
			if c < 1 || c > n {
				t.Fatalf("count %d out of range 1..%d", c, n)
			}
			if distinct[c] {
				t.Fatalf("count %d handed out twice — the increment is not atomic", c)
			}
			distinct[c] = true
		}
		got, _ := r.GetAccountLockByUserID(ctx(), "u1")
		if got == nil || got.FailedCount != n {
			t.Fatalf("expected FailedCount=%d; got %+v", n, got)
		}
	}},
	{"set_state_and_auto_unlock", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_, _ = r.CreateAccountLock(ctx(), domain.NewAccountLock{
			ID: "l1", UserID: "u1", CreatedAt: now, UpdatedAt: now,
		})
		until := now.Add(time.Hour)
		if err := r.SetAccountLockState(ctx(), "l1", domain.LockState{
			LockedUntil: &until, LockedReason: ptr("brute"), LockCount: 1,
		}, now); err != nil {
			t.Fatalf("SetAccountLockState: %v", err)
		}
		got, _ := r.GetAccountLockByUserID(ctx(), "u1")
		if got == nil || got.LockedUntil == nil || got.LockCount != 1 {
			t.Fatalf("expected locked; got %+v", got)
		}
		if err := r.AutoUnlockAccount(ctx(), "l1", now.Add(2*time.Hour)); err != nil {
			t.Fatalf("AutoUnlockAccount: %v", err)
		}
		got, _ = r.GetAccountLockByUserID(ctx(), "u1")
		if got == nil || got.LockedUntil != nil {
			t.Fatalf("expected unlocked; got %+v", got)
		}
	}},
	{"reset_failed_count", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_, _ = r.CreateAccountLock(ctx(), domain.NewAccountLock{
			ID: "l1", UserID: "u1", FailedCount: 5, CreatedAt: now, UpdatedAt: now,
		})
		if err := r.ResetAccountLockFailedCount(ctx(), "l1", now.Add(time.Second)); err != nil {
			t.Fatalf("ResetAccountLockFailedCount: %v", err)
		}
		got, _ := r.GetAccountLockByUserID(ctx(), "u1")
		if got == nil || got.FailedCount != 0 {
			t.Fatalf("expected 0; got %+v", got)
		}
	}},
}

// ----- unlock tokens -----

var unlockTokenCases = []testCase{
	{"create_consume_single_use", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateUnlockToken(ctx(), domain.NewUnlockToken{
			ID: "ut1", UserID: "u1", TokenHash: "tok",
			ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.ConsumeUnlockToken(ctx(), "tok")
		if err != nil || got == nil {
			t.Fatalf("first consume: %+v err=%v", got, err)
		}
		got2, err := r.ConsumeUnlockToken(ctx(), "tok")
		if got2 != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("second consume: %+v err=%v", got2, err)
		}
	}},
	{"consume_expired_returns_not_found", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateUnlockToken(ctx(), domain.NewUnlockToken{
			ID: "ut1", UserID: "u1", TokenHash: "tok",
			ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour),
		})
		got, err := r.ConsumeUnlockToken(ctx(), "tok")
		if got != nil || !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected (nil, ErrNotFound); got (%+v, %v)", got, err)
		}
	}},
	{"delete_all_for_user", func(t *testing.T, r repo.Repository) {
		mustCreateUser(t, r, "u1", "alice@example.com")
		now := nowUTC()
		_ = r.CreateUnlockToken(ctx(), domain.NewUnlockToken{
			ID: "ut1", UserID: "u1", TokenHash: "t1", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		_ = r.CreateUnlockToken(ctx(), domain.NewUnlockToken{
			ID: "ut2", UserID: "u1", TokenHash: "t2", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
		n, err := r.DeleteAllUnlockTokensForUser(ctx(), "u1")
		if err != nil || n != 2 {
			t.Fatalf("expected n=2; got (%d, %v)", n, err)
		}
	}},
}

// ----- webhooks -----

var webhookCases = []testCase{
	{"create_get_by_id", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateWebhook(ctx(), domain.NewWebhook{
			ID: "w1", URL: "https://x", Secret: "s", Events: json.RawMessage(`["user.created"]`),
			Active: true, CreatedAt: now, UpdatedAt: now,
		})
		got, err := r.GetWebhookByID(ctx(), "w1")
		if err != nil || got == nil || got.URL != "https://x" {
			t.Fatalf("unexpected: %+v err=%v", got, err)
		}
	}},
	{"list_active_filters", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateWebhook(ctx(), domain.NewWebhook{
			ID: "w1", URL: "https://a", Secret: "s", Events: json.RawMessage(`[]`), Active: true, CreatedAt: now, UpdatedAt: now,
		})
		_ = r.CreateWebhook(ctx(), domain.NewWebhook{
			ID: "w2", URL: "https://b", Secret: "s", Events: json.RawMessage(`[]`), Active: false, CreatedAt: now, UpdatedAt: now,
		})
		out, err := r.ListActiveWebhooks(ctx())
		if err != nil || len(out) != 1 || out[0].ID != "w1" {
			t.Fatalf("unexpected: len=%d out=%+v err=%v", len(out), out, err)
		}
		all, err := r.ListWebhooks(ctx())
		if err != nil || len(all) != 2 {
			t.Fatalf("expected 2; got len=%d err=%v", len(all), err)
		}
	}},
	{"update_webhook", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateWebhook(ctx(), domain.NewWebhook{
			ID: "w1", URL: "https://a", Secret: "s", Events: json.RawMessage(`[]`), Active: true, CreatedAt: now, UpdatedAt: now,
		})
		newURL := "https://updated"
		updated, err := r.UpdateWebhook(ctx(), "w1", domain.UpdateWebhook{
			URL: &newURL, UpdatedAt: ptr(now.Add(time.Second)),
		})
		if err != nil || updated.URL != newURL {
			t.Fatalf("unexpected: %+v err=%v", updated, err)
		}
	}},
	{"delete_not_found", func(t *testing.T, r repo.Repository) {
		err := r.DeleteWebhook(ctx(), "missing")
		if !errors.Is(err, yautherr.ErrNotFound) {
			t.Fatalf("expected ErrNotFound; got %v", err)
		}
	}},
}

// ----- webhook deliveries -----

var webhookDeliveryCases = []testCase{
	{"create_and_list_by_webhook", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateWebhook(ctx(), domain.NewWebhook{
			ID: "w1", URL: "https://x", Secret: "s", Events: json.RawMessage(`[]`),
			Active: true, CreatedAt: now, UpdatedAt: now,
		})
		_ = r.CreateWebhookDelivery(ctx(), domain.NewWebhookDelivery{
			ID: "d1", WebhookID: "w1", EventType: "user.created",
			Payload: json.RawMessage(`{}`), Success: true, Attempt: 1, CreatedAt: now,
		})
		_ = r.CreateWebhookDelivery(ctx(), domain.NewWebhookDelivery{
			ID: "d2", WebhookID: "w1", EventType: "user.created",
			Payload: json.RawMessage(`{}`), Success: false, Attempt: 2, CreatedAt: now.Add(time.Second),
		})
		out, err := r.ListWebhookDeliveriesByWebhookID(ctx(), "w1", 0)
		if err != nil || len(out) != 2 {
			t.Fatalf("expected 2; got len=%d err=%v", len(out), err)
		}
		// limit applies.
		one, err := r.ListWebhookDeliveriesByWebhookID(ctx(), "w1", 1)
		if err != nil || len(one) != 1 {
			t.Fatalf("expected 1; got len=%d err=%v", len(one), err)
		}
	}},
}

// ----- webhook retries -----

var webhookRetryCases = []testCase{
	{"claim_returns_only_due_rows", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateScheduledRetry(ctx(), domain.NewScheduledWebhookRetry{
			ID: "r1", WebhookID: "w1", EventType: "e", Payload: []byte(`{}`),
			Attempt: 1, NotBefore: now.Add(-time.Second), CreatedAt: now,
		})
		_ = r.CreateScheduledRetry(ctx(), domain.NewScheduledWebhookRetry{
			ID: "r2", WebhookID: "w1", EventType: "e", Payload: []byte(`{}`),
			Attempt: 1, NotBefore: now.Add(time.Hour), CreatedAt: now,
		})
		got, err := r.ClaimDueRetries(ctx(), now, 10)
		if err != nil {
			t.Fatalf("claim: %v", err)
		}
		if len(got) != 1 || got[0].ID != "r1" {
			t.Fatalf("expected only r1 to be due; got %+v", got)
		}
	}},
	{"claim_removes_returned_rows", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		_ = r.CreateScheduledRetry(ctx(), domain.NewScheduledWebhookRetry{
			ID: "r1", WebhookID: "w1", EventType: "e", Payload: []byte(`{}`),
			Attempt: 1, NotBefore: now.Add(-time.Second), CreatedAt: now,
		})
		first, err := r.ClaimDueRetries(ctx(), now, 10)
		if err != nil || len(first) != 1 {
			t.Fatalf("first claim: len=%d err=%v", len(first), err)
		}
		// A second claim must not return the same row.
		second, err := r.ClaimDueRetries(ctx(), now, 10)
		if err != nil || len(second) != 0 {
			t.Fatalf("second claim: len=%d err=%v", len(second), err)
		}
	}},
	{"claim_respects_limit", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		for i, id := range []string{"r1", "r2", "r3"} {
			_ = r.CreateScheduledRetry(ctx(), domain.NewScheduledWebhookRetry{
				ID: id, WebhookID: "w1", EventType: "e", Payload: []byte(`{}`),
				Attempt: 1, NotBefore: now.Add(time.Duration(-i) * time.Second), CreatedAt: now,
			})
		}
		got, err := r.ClaimDueRetries(ctx(), now, 2)
		if err != nil || len(got) != 2 {
			t.Fatalf("expected 2; got len=%d err=%v", len(got), err)
		}
	}},
	{"delete_idempotent", func(t *testing.T, r repo.Repository) {
		// Deleting a non-existent row should not return an error —
		// callers may invoke this opportunistically.
		if err := r.DeleteScheduledRetry(ctx(), "missing"); err != nil {
			t.Fatalf("expected no error for missing id; got %v", err)
		}
	}},
}

// ----- memberships -----
//
// The owner ceiling (see "the owner ceiling" on domain.UpdateMembership):
// CreateMembership and UpdateMembership must refuse role == "owner" unless the
// payload explicitly sets OwnerRoleAuthorized. Each backend carries its own
// copy of the check, so the invariant is asserted here rather than against one
// of them.

var membershipCases = []testCase{
	{"create_refuses_unauthorized_owner", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		mustCreateUser(t, r, "u1", "alice@example.com")
		if _, err := r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrganization: %v", err)
		}
		_, err := r.CreateMembership(ctx(), domain.NewMembership{
			ID: "m1", OrganizationID: "o1", UserID: "u1",
			Role: "owner", Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
		})
		if !errors.Is(err, yautherr.ErrOwnerProtected) {
			t.Fatalf("CreateMembership(owner): got %v want ErrOwnerProtected", err)
		}
		got, err := r.GetMembershipByOrgUser(ctx(), "o1", "u1")
		if err != nil {
			t.Fatalf("GetMembershipByOrgUser: %v", err)
		}
		if got != nil {
			t.Fatalf("refused create still wrote a row: %+v", got)
		}
	}},
	{"create_allows_authorized_owner", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		mustCreateUser(t, r, "u1", "alice@example.com")
		if _, err := r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrganization: %v", err)
		}
		m, err := r.CreateMembership(ctx(), domain.NewMembership{
			ID: "m1", OrganizationID: "o1", UserID: "u1",
			Role: "owner", Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
			OwnerRoleAuthorized: true,
		})
		if err != nil {
			t.Fatalf("authorized owner create refused: %v", err)
		}
		if m.Role != "owner" {
			t.Fatalf("role: got %q want owner", m.Role)
		}
	}},
	{"update_refuses_unauthorized_promotion", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		mustCreateUser(t, r, "u1", "alice@example.com")
		if _, err := r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrganization: %v", err)
		}
		if _, err := r.CreateMembership(ctx(), domain.NewMembership{
			ID: "m1", OrganizationID: "o1", UserID: "u1",
			Role: "member", Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateMembership: %v", err)
		}
		if _, err := r.UpdateMembership(ctx(), "m1", domain.UpdateMembership{
			Role: ptr("owner"),
		}); !errors.Is(err, yautherr.ErrOwnerProtected) {
			t.Fatalf("UpdateMembership(->owner): got %v want ErrOwnerProtected", err)
		}
		got, _ := r.GetMembershipByOrgUser(ctx(), "o1", "u1")
		if got == nil || got.Role != "member" {
			t.Fatalf("role changed despite the refusal: %+v", got)
		}
	}},
	{"update_allows_authorized_promotion", func(t *testing.T, r repo.Repository) {
		now := nowUTC()
		mustCreateUser(t, r, "u1", "alice@example.com")
		if _, err := r.CreateOrganization(ctx(), domain.NewOrganization{
			ID: "o1", Name: "Acme", Slug: "acme", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateOrganization: %v", err)
		}
		if _, err := r.CreateMembership(ctx(), domain.NewMembership{
			ID: "m1", OrganizationID: "o1", UserID: "u1",
			Role: "member", Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("CreateMembership: %v", err)
		}
		if _, err := r.UpdateMembership(ctx(), "m1", domain.UpdateMembership{
			Role: ptr("owner"), OwnerRoleAuthorized: true,
		}); err != nil {
			t.Fatalf("authorized promotion refused: %v", err)
		}
		got, _ := r.GetMembershipByOrgUser(ctx(), "o1", "u1")
		if got == nil || got.Role != "owner" {
			t.Fatalf("promotion did not take effect: %+v", got)
		}
	}},
}
