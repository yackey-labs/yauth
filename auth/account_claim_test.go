package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo/memrepo"
	"github.com/yackey-labs/yauth/yautherr"
)

type squattedAccount struct {
	repo *memrepo.Repo
	user *domain.User
}

// seedSquattedAccount builds the state a squatter leaves behind on someone
// else's address: a password and its history, a session, a refresh token, an
// OAuth2 consent, a passkey, a social link, an SSO link, a personal API key,
// TOTP and backup codes.
func seedSquattedAccount(t *testing.T, verified bool) squattedAccount {
	t.Helper()
	ctx := context.Background()
	r := memrepo.New()
	now := time.Now().UTC()
	u, err := r.CreateUser(ctx, domain.NewUser{ID: "u1", Email: "victim@corp.example", EmailVerified: verified, Role: "user", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	uid := u.ID
	steps := []error{
		r.UpsertPassword(ctx, domain.NewPassword{UserID: uid, PasswordHash: "squatter-hash"}),
		r.AppendPasswordHistory(ctx, domain.NewPasswordHistory{ID: "ph1", UserID: uid, PasswordHash: "squatter-old-hash", CreatedAt: now}),
		r.CreateConsent(ctx, domain.NewConsent{ID: "co1", UserID: uid, ClientID: "squatter-client", Scopes: []byte(`["openid"]`), CreatedAt: now}),
		r.CreateSession(ctx, domain.NewSession{ID: "s1", UserID: uid, TokenHash: "sess-hash", ExpiresAt: now.Add(time.Hour), CreatedAt: now}),
		r.CreateRefreshToken(ctx, domain.NewRefreshToken{ID: "rt1", UserID: uid, TokenHash: "rt-hash", FamilyID: "fam1", ExpiresAt: now.Add(time.Hour), CreatedAt: now}),
		r.CreatePasskey(ctx, domain.NewWebauthnCredential{ID: "pk1", UserID: uid, Name: "squatter key", Credential: []byte(`{}`), CreatedAt: now}),
		r.CreateOAuthAccount(ctx, domain.NewOAuthAccount{ID: "oa1", UserID: uid, Provider: "google", ProviderUserID: "squatter-google", CreatedAt: now, UpdatedAt: now}),
		r.CreateAPIKey(ctx, domain.NewAPIKey{ID: "k1", UserID: &uid, KeyPrefix: "pfx1", KeyHash: "kh", Name: "squatter key", Scopes: []byte(`[]`), CreatedAt: now, CreatedByUserID: uid}),
		r.CreateTOTP(ctx, domain.NewTOTPSecret{ID: "totp1", UserID: uid, EncryptedSecret: "enc", Verified: true, CreatedAt: now}),
		r.CreateBackupCode(ctx, domain.NewBackupCode{ID: "bc1", UserID: uid, CodeHash: "bch", CreatedAt: now}),
	}
	for _, err := range steps {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.CreateExternalIdentity(ctx, domain.NewExternalIdentity{ID: "ext1", UserID: uid, Provider: "saml:https://rogue.example/", ExternalID: "squatter", LinkedAt: now, LastLoginAt: now}); err != nil {
		t.Fatal(err)
	}
	return squattedAccount{repo: r, user: &u}
}

type remaining struct {
	password, passwordHistory, session, refreshToken, consents, passkeys, oauthLinks, ssoLinks, apiKeys, totp, backupCodes bool
}

func whatRemains(t *testing.T, r *memrepo.Repo, uid string) remaining {
	t.Helper()
	ctx := context.Background()
	var out remaining
	if _, err := r.GetPasswordByUserID(ctx, uid); err == nil {
		out.password = true
	} else if !errors.Is(err, yautherr.ErrNotFound) {
		t.Fatal(err)
	}
	if h, _ := r.GetPasswordHistory(ctx, uid, 10); len(h) > 0 {
		out.passwordHistory = true
	}
	if s, _ := r.GetSessionByTokenHash(ctx, "sess-hash"); s != nil {
		out.session = true
	}
	if cs, _ := r.ListConsentsByUserID(ctx, uid); len(cs) > 0 {
		out.consents = true
	}
	if rt, _ := r.GetRefreshTokenByHash(ctx, "rt-hash"); rt != nil && !rt.Revoked {
		out.refreshToken = true
	}
	pks, _ := r.GetPasskeysByUserID(ctx, uid)
	out.passkeys = len(pks) > 0
	oas, _ := r.GetOAuthAccountsByUserID(ctx, uid)
	out.oauthLinks = len(oas) > 0
	exts, _ := r.ListExternalIdentitiesByUser(ctx, uid)
	out.ssoLinks = len(exts) > 0
	keys, _ := r.ListAPIKeysByUserID(ctx, uid)
	out.apiKeys = len(keys) > 0
	if s, _ := r.GetTOTPByUserID(ctx, uid, nil); s != nil {
		out.totp = true
	}
	codes, _ := r.GetUnusedBackupCodesByUserID(ctx, uid)
	out.backupCodes = len(codes) > 0
	return out
}

func TestClaimByTakeoverRemovesEveryWayInSetUpBeforeTheProof(t *testing.T) {
	acct := seedSquattedAccount(t, false)

	claimed, err := ClaimUnverifiedAccount(context.Background(), acct.repo, acct.user, InboxProofTakeover)
	if err != nil || !claimed {
		t.Fatalf("claim = (%v, %v); want (true, nil)", claimed, err)
	}
	want := remaining{totp: true, backupCodes: true}
	if got := whatRemains(t, acct.repo, acct.user.ID); got != want {
		t.Fatalf("a takeover removes every way in and keeps the second factor, so mailbox access alone does not get past it;\n got %+v\nwant %+v", got, want)
	}
	stored, _ := acct.repo.GetUserByID(context.Background(), acct.user.ID)
	if !stored.EmailVerified || !acct.user.EmailVerified {
		t.Fatalf("claimed account must read email_verified=true (stored %v, caller's copy %v)", stored.EmailVerified, acct.user.EmailVerified)
	}
	if stored.ClaimedAt == nil || acct.user.ClaimedAt == nil {
		t.Fatalf("a takeover must stamp claimed_at (stored %v, caller's copy %v)", stored.ClaimedAt, acct.user.ClaimedAt)
	}
}

// accessCheckingRepo fails the claim if it reaches the sign-in methods while
// the account can still be used to add one.
type accessCheckingRepo struct {
	*memrepo.Repo
	t *testing.T
}

func (r accessCheckingRepo) GetPasskeysByUserID(ctx context.Context, userID string) ([]*domain.WebauthnCredential, error) {
	u, _ := r.GetUserByID(ctx, userID)
	if u == nil || u.ClaimedAt == nil {
		r.t.Error("sign-in methods were removed before claimed_at cut off bearer access tokens")
	}
	if s, _ := r.GetSessionByTokenHash(ctx, "sess-hash"); s != nil {
		r.t.Error("sign-in methods were removed while the registrant's session was still live")
	}
	return r.Repo.GetPasskeysByUserID(ctx, userID)
}

func TestClaimByTakeoverCutsOffAccessBeforeRemovingSignInMethods(t *testing.T) {
	acct := seedSquattedAccount(t, false)

	if _, err := ClaimUnverifiedAccount(context.Background(), accessCheckingRepo{acct.repo, t}, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}
}

// signInDuringClaimRepo plays a registrant whose sign-in checked the old
// password before the claim removed it and finishes while the claim is still
// removing sign-in methods: it mints a session, a refresh token and an access
// token, and joins an org through that session.
type signInDuringClaimRepo struct {
	*memrepo.Repo
	t        *testing.T
	signedIn time.Time
}

func (r *signInDuringClaimRepo) GetPasskeysByUserID(ctx context.Context, userID string) ([]*domain.WebauthnCredential, error) {
	if r.signedIn.IsZero() {
		r.signedIn = time.Now().UTC()
		steps := []error{
			r.CreateSession(ctx, domain.NewSession{ID: "late-s", UserID: userID, TokenHash: "late-sess-hash", ExpiresAt: r.signedIn.Add(time.Hour), CreatedAt: r.signedIn}),
			r.CreateRefreshToken(ctx, domain.NewRefreshToken{ID: "late-rt", UserID: userID, TokenHash: "late-rt-hash", FamilyID: "late-fam", ExpiresAt: r.signedIn.Add(time.Hour), CreatedAt: r.signedIn}),
		}
		for _, err := range steps {
			if err != nil {
				r.t.Fatal(err)
			}
		}
		seedOrg(r.t, r.Repo, "org-joined-late", "Late", "late")
		if _, err := r.CreateMembership(ctx, domain.NewMembership{ID: "m-late", OrganizationID: "org-joined-late", UserID: userID, Role: RoleMember, Status: domain.MembershipActive, CreatedAt: r.signedIn, UpdatedAt: r.signedIn}); err != nil {
			r.t.Fatal(err)
		}
	}
	return r.Repo.GetPasskeysByUserID(ctx, userID)
}

func TestClaimByTakeoverCutsOffASignInThatCompletesWhileTheClaimRuns(t *testing.T) {
	ctx := context.Background()
	acct := seedSquattedAccount(t, false)
	r := &signInDuringClaimRepo{Repo: acct.repo, t: t}

	if _, err := ClaimUnverifiedAccount(ctx, r, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}

	if s, _ := acct.repo.GetSessionByTokenHash(ctx, "late-sess-hash"); s != nil {
		t.Error("a session minted while the claim ran survived it")
	}
	if rt, _ := acct.repo.GetRefreshTokenByHash(ctx, "late-rt-hash"); rt != nil && !rt.Revoked {
		t.Error("a refresh token minted while the claim ran survived it")
	}
	stored, _ := acct.repo.GetUserByID(ctx, acct.user.ID)
	if !stored.PredatesClaim(r.signedIn) {
		t.Errorf("an access token issued at %v while the claim ran is still accepted (claimed_at %v)", r.signedIn, stored.ClaimedAt)
	}
	if m, _ := acct.repo.GetMembershipByOrgUser(ctx, "org-joined-late", acct.user.ID); m != nil {
		t.Error("a membership formed while the claim ran survived it")
	}
}

func TestClaimByTakeoverRemovesMembershipsInOrgsThatCannotVouchForTheAddress(t *testing.T) {
	ctx := context.Background()
	acct := seedSquattedAccount(t, false)
	r := acct.repo
	uid := acct.user.ID
	seedOrg(t, r, "org-verified", "Corp", "corp")
	seedDomain(t, r, "org-verified", "corp.example", domain.DomainVerified, false, true, "member")
	seedOrg(t, r, "org-joined", "Joined", "joined")
	seedOrg(t, r, "org-founded", "Founded", "founded")
	now := time.Now().UTC()
	for _, m := range []domain.NewMembership{
		{ID: "m-verified", OrganizationID: "org-verified", UserID: uid, Role: RoleMember, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now},
		{ID: "m-joined", OrganizationID: "org-joined", UserID: uid, Role: RoleMember, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now},
		{ID: "m-founded", OrganizationID: "org-founded", UserID: uid, Role: RoleOwner, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now, OwnerRoleAuthorized: true},
	} {
		if _, err := r.CreateMembership(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := ClaimUnverifiedAccount(ctx, r, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}

	kept := map[string]bool{}
	ms, _ := r.ListMembershipsByUser(ctx, uid)
	for _, m := range ms {
		kept[m.OrganizationID] = true
	}
	want := map[string]bool{"org-verified": true, "org-founded": true}
	if len(kept) != len(want) || !kept["org-verified"] || !kept["org-founded"] {
		t.Fatalf("memberships after the claim = %v; want the verified-domain org and the org it is last owner of (%v)", kept, want)
	}
}

func TestClaimByConfirmationKeepsPasswordSessionsAndSecondFactor(t *testing.T) {
	acct := seedSquattedAccount(t, false)

	claimed, err := ClaimUnverifiedAccount(context.Background(), acct.repo, acct.user, InboxProofConfirmation)
	if err != nil || !claimed {
		t.Fatalf("claim = (%v, %v); want (true, nil)", claimed, err)
	}
	want := remaining{password: true, passwordHistory: true, session: true, refreshToken: true, consents: true, totp: true, backupCodes: true}
	if got := whatRemains(t, acct.repo, acct.user.ID); got != want {
		t.Fatalf("a verification link removes passkeys, links and API keys only;\n got %+v\nwant %+v", got, want)
	}
	if !acct.user.EmailVerified {
		t.Fatal("claimed account must read email_verified=true")
	}
	if acct.user.ClaimedAt != nil {
		t.Fatal("a verification link must not stamp claimed_at: the registrant's tokens are kept like their password")
	}
}

func seedConnection(t *testing.T, r *memrepo.Repo, id, orgID string, kind domain.ConnectionKind, config string) {
	t.Helper()
	now := time.Now().UTC()
	if _, err := r.CreateSsoConnection(context.Background(), domain.NewSsoConnection{
		ID: id, OrganizationID: orgID, Kind: kind, Name: id, Status: domain.ConnectionStatusActive,
		Config: []byte(config), CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestClaimByConfirmationKeepsSSOLinksUnderAnIdPOnlyInstallWideConnectionsUse(t *testing.T) {
	ctx := context.Background()
	for _, proof := range []InboxProof{InboxProofConfirmation, InboxProofTakeover} {
		acct := seedSquattedAccount(t, false)
		r := acct.repo
		uid := acct.user.ID
		seedOrg(t, r, "org-a", "A", "a")
		seedConnection(t, r, "global-oidc", "", domain.ConnectionKindOIDCClient, `{"discovery_url":"https://login.operator.example/.well-known/openid-configuration"}`)
		seedConnection(t, r, "global-saml", "", domain.ConnectionKindSamlSP, `{"idp_entity_id":"https://saml.operator.example/"}`)
		seedConnection(t, r, "global-shared", "", domain.ConnectionKindOIDCClient, `{"discovery_url":"https://shared.example/"}`)
		seedConnection(t, r, "org-shared", "org-a", domain.ConnectionKindOIDCClient, `{"discovery_url":"https://shared.example"}`)
		now := time.Now().UTC()
		for _, link := range []domain.NewExternalIdentity{
			{ID: "ext-global-oidc", UserID: uid, Provider: "oidc:https://login.operator.example", ExternalID: "s1", LinkedAt: now, LastLoginAt: now},
			{ID: "ext-global-saml", UserID: uid, Provider: "saml:https://saml.operator.example/", ExternalID: "s2", LinkedAt: now, LastLoginAt: now},
			{ID: "ext-shared", UserID: uid, Provider: "oidc:https://shared.example", ExternalID: "s3", LinkedAt: now, LastLoginAt: now},
		} {
			if _, err := r.CreateExternalIdentity(ctx, link); err != nil {
				t.Fatal(err)
			}
		}

		if _, err := ClaimUnverifiedAccount(ctx, r, acct.user, proof); err != nil {
			t.Fatal(err)
		}

		kept := map[string]bool{}
		links, _ := r.ListExternalIdentitiesByUser(ctx, uid)
		for _, l := range links {
			kept[l.ID] = true
		}
		want := map[string]bool{}
		if proof == InboxProofConfirmation {
			want = map[string]bool{"ext-global-oidc": true, "ext-global-saml": true}
		}
		if len(kept) != len(want) || kept["ext-global-oidc"] != want["ext-global-oidc"] || kept["ext-global-saml"] != want["ext-global-saml"] {
			t.Errorf("proof %d kept SSO links %v; want %v (an IdP an org connection also uses, or the squatter's rogue IdP, never survives)", proof, kept, want)
		}
	}
}

func TestClaimLeavesAnAlreadyVerifiedAccountAlone(t *testing.T) {
	acct := seedSquattedAccount(t, true)
	before := whatRemains(t, acct.repo, acct.user.ID)

	claimed, err := ClaimUnverifiedAccount(context.Background(), acct.repo, acct.user, InboxProofTakeover)
	if err != nil || claimed {
		t.Fatalf("claim = (%v, %v); want (false, nil) for a verified account", claimed, err)
	}
	if got := whatRemains(t, acct.repo, acct.user.ID); got != before {
		t.Fatalf("a verified account must keep its sign-in methods; before %+v after %+v", before, got)
	}
}

func TestConnectionVouchesForAddress(t *testing.T) {
	ctx := context.Background()
	r := memrepo.New()
	seedOrg(t, r, "org-verified", "Corp", "corp")
	seedDomain(t, r, "org-verified", "corp.example", domain.DomainVerified, false, true, "member")
	seedOrg(t, r, "org-pending", "Pending", "pending")
	seedDomain(t, r, "org-pending", "pending.example", domain.DomainPending, false, true, "member")
	seedOrg(t, r, "org-none", "Rogue", "rogue")

	cases := []struct {
		name  string
		org   string
		email string
		want  bool
	}{
		{"install-wide connection", "", "anyone@anywhere.example", true},
		{"org with a verified domain covering the address", "org-verified", "alice@corp.example", true},
		{"org asserting an address outside its verified domain", "org-verified", "alice@gmail.example", false},
		{"org whose domain claim is still pending", "org-pending", "alice@pending.example", false},
		{"org with no domain at all", "org-none", "alice@corp.example", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ConnectionVouchesForAddress(ctx, r, &domain.SsoConnection{ID: "c", OrganizationID: tc.org}, tc.email)
			if err != nil || got != tc.want {
				t.Fatalf("got (%v, %v); want (%v, nil)", got, err, tc.want)
			}
		})
	}
}

func TestClaimByTakeoverReturnsOnlyOnceTheSecondItWasStampedInHasPassed(t *testing.T) {
	acct := seedSquattedAccount(t, false)

	if _, err := ClaimUnverifiedAccount(context.Background(), acct.repo, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Now().UTC().Truncate(time.Second)
	if acct.user.PredatesClaim(issuedAt) {
		t.Fatalf("a token issued as the claim returns (iat %v) reads as issued before claimed_at %v", issuedAt, acct.user.ClaimedAt)
	}
}

func TestMembershipFromBeforeTheClaimAnchorsSSOOnlyInAnOrgThatVouchesForTheAddress(t *testing.T) {
	ctx := context.Background()
	acct := seedSquattedAccount(t, false)
	r := acct.repo
	uid := acct.user.ID
	seedOrg(t, r, "org-verified", "Corp", "corp")
	seedDomain(t, r, "org-verified", "corp.example", domain.DomainVerified, false, true, "member")
	seedOrg(t, r, "org-founded", "Founded", "founded")
	now := time.Now().UTC()
	for _, m := range []domain.NewMembership{
		{ID: "m-verified", OrganizationID: "org-verified", UserID: uid, Role: RoleMember, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now},
		{ID: "m-founded", OrganizationID: "org-founded", UserID: uid, Role: RoleOwner, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now, OwnerRoleAuthorized: true},
	} {
		if _, err := r.CreateMembership(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ClaimUnverifiedAccount(ctx, r, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}

	jitOff := func(org string) *domain.SsoConnection {
		return &domain.SsoConnection{ID: "c-" + org, OrganizationID: org, JitProvisioningEnabled: false}
	}
	if !ConnectionMayBindExistingUser(ctx, r, jitOff("org-verified"), acct.user) {
		t.Fatal("a membership the claim kept because its org vouches for the address must still anchor that org's connection")
	}
	if ConnectionMayBindExistingUser(ctx, r, jitOff("org-founded"), acct.user) {
		t.Fatal("a membership the claim could not remove must not anchor the connection of an org that cannot vouch")
	}
}

// claimBeforeSessionStored runs a takeover claim of the account a session is
// being stored for, just before storing it: a sign-in that checked the
// registrant's credential, then lost the race to the mailbox owner.
type claimBeforeSessionStored struct {
	*memrepo.Repo
	t       *testing.T
	claimed bool
}

func (r *claimBeforeSessionStored) CreateSession(ctx context.Context, in domain.NewSession) error {
	if !r.claimed {
		r.claimed = true
		u, err := r.Repo.GetUserByID(ctx, in.UserID)
		if err != nil {
			r.t.Fatal(err)
		}
		if _, err := ClaimUnverifiedAccount(ctx, r.Repo, u, InboxProofTakeover); err != nil {
			r.t.Fatal(err)
		}
	}
	return r.Repo.CreateSession(ctx, in)
}

func TestSessionIssuedWhileATakeoverClaimRunsIsWithdrawn(t *testing.T) {
	ctx := context.Background()
	acct := seedSquattedAccount(t, false)
	r := &claimBeforeSessionStored{Repo: acct.repo, t: t}

	raw, sess, err := IssueSessionUnlessClaimed(ctx, r, acct.user, nil, nil, time.Hour)
	if !errors.Is(err, ErrClaimedDuringSignIn) {
		t.Fatalf("err = %v, want ErrClaimedDuringSignIn", err)
	}
	if raw != "" || sess != nil {
		t.Error("a refused sign-in handed back a session")
	}
	if _, n, _ := acct.repo.ListSessions(ctx, domain.ListSessionsFilters{UserID: &acct.user.ID}); n != 0 {
		t.Errorf("%d sessions remain for the claimed account", n)
	}
}

// signInBetweenTheClaimsCutOffs reads the account the way a sign-in does
// before checking its credential, at the point where the claim has cut off
// access once and removed the password but has not yet removed the other
// sign-in methods: a registrant whose passkey is still there.
type signInBetweenTheClaimsCutOffs struct {
	*memrepo.Repo
	t      *testing.T
	readAs *domain.User
}

func (r *signInBetweenTheClaimsCutOffs) GetPasskeysByUserID(ctx context.Context, userID string) ([]*domain.WebauthnCredential, error) {
	if r.readAs == nil {
		u, err := r.Repo.GetUserByID(ctx, userID)
		if err != nil {
			r.t.Fatal(err)
		}
		r.readAs = u
	}
	return r.Repo.GetPasskeysByUserID(ctx, userID)
}

func TestSessionForASignInThatReadTheAccountMidClaimIsWithdrawn(t *testing.T) {
	ctx := context.Background()
	acct := seedSquattedAccount(t, false)
	r := &signInBetweenTheClaimsCutOffs{Repo: acct.repo, t: t}
	if _, err := ClaimUnverifiedAccount(ctx, r, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}
	if r.readAs == nil || r.readAs.ClaimedAt == nil {
		t.Fatal("the sign-in did not read the account after the claim's first cut-off")
	}

	_, _, err := IssueSessionUnlessClaimed(ctx, acct.repo, r.readAs, nil, nil, time.Hour)
	if !errors.Is(err, ErrClaimedDuringSignIn) {
		t.Fatalf("err = %v, want ErrClaimedDuringSignIn: a sign-in that read the account mid-claim kept its session", err)
	}
	if _, n, _ := acct.repo.ListSessions(ctx, domain.ListSessionsFilters{UserID: &acct.user.ID}); n != 0 {
		t.Errorf("%d sessions remain for the claimed account", n)
	}
}

func TestSessionIssuedForAnAccountNotClaimedMeanwhileIsKept(t *testing.T) {
	ctx := context.Background()
	acct := seedSquattedAccount(t, false)
	if _, err := ClaimUnverifiedAccount(ctx, acct.repo, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}

	raw, sess, err := IssueSessionUnlessClaimed(ctx, acct.repo, acct.user, nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if raw == "" || sess == nil {
		t.Fatal("no session issued")
	}
	if got, _ := acct.repo.GetSessionByID(ctx, sess.ID); got == nil {
		t.Error("the owner's session was withdrawn")
	}
}

func TestExternalIdentityStillLinks(t *testing.T) {
	ctx := context.Background()
	acct := seedSquattedAccount(t, false)
	const provider, ext = "saml:https://rogue.example/", "squatter"

	if ok, err := ExternalIdentityStillLinks(ctx, acct.repo, provider, ext, acct.user.ID); err != nil || !ok {
		t.Errorf("link in place: got %v, %v; want true", ok, err)
	}
	if ok, _ := ExternalIdentityStillLinks(ctx, acct.repo, provider, ext, "someone-else"); ok {
		t.Error("a link to another account counted as this account's")
	}
	if _, err := ClaimUnverifiedAccount(ctx, acct.repo, acct.user, InboxProofTakeover); err != nil {
		t.Fatal(err)
	}
	if ok, err := ExternalIdentityStillLinks(ctx, acct.repo, provider, ext, acct.user.ID); err != nil || ok {
		t.Errorf("link removed by a claim: got %v, %v; want false", ok, err)
	}
}

func TestSecondClaimStampIsLaterThanTheFirstEvenIfTheClockHasNotMoved(t *testing.T) {
	first := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	if second := stampAfter(first); !second.After(first) {
		t.Errorf("second stamp %v is not after the first %v, so a sign-in that read the first cannot tell them apart", second, first)
	}
}
