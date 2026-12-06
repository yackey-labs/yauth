package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

// InboxProof says how the person who controls an account's mailbox has just
// shown up, which decides how much of what was set up before them survives.
type InboxProof int

const (
	// InboxProofConfirmation is a followed verification link. The person
	// confirming may well be the one who registered, so the password, signed-in
	// sessions, tokens, OAuth2 consents and org memberships stay; passkeys,
	// social and SSO links and personal API keys go, except SSO links under an
	// IdP that only install-wide connections point at: the operator chose to
	// trust that IdP to create accounts, and one that does not send
	// email_verified (Entra, for one) leaves every account it creates
	// unverified, so removing its link on the first verification click would
	// lock the account out of SSO. plugins/organizations lets
	// an unverified account found, join or take over an org only where the
	// org's verified domain covers its address, so a membership kept here
	// either vouches for the address or predates that rule.
	InboxProofConfirmation InboxProof = iota + 1
	// InboxProofTakeover is a password reset, a magic link, or a sign-in
	// through a provider that vouches for the address. Everything that let the
	// earlier holder in goes: the password and its history, sessions, refresh
	// tokens, OAuth2 consents, and memberships in orgs that have not verified
	// the address's domain. The account is stamped domain.User.ClaimedAt, and
	// access tokens, authorization codes and device approvals issued before it
	// stop working.
	//
	// TOTP and backup codes stay. An account cannot enrol a second factor
	// until its address is verified, so one found here was enrolled by
	// someone who could sign in to the account before that rule existed, and
	// the person proving the mailbox must still present it.
	InboxProofTakeover
)

// AccountClaimRepo is the slice of the repository ClaimUnverifiedAccount
// writes to.
type AccountClaimRepo interface {
	repo.UserRepository
	repo.SessionRepository
	repo.PasswordRepository
	repo.PasswordHistoryRepository
	repo.RefreshTokenRepository
	repo.ConsentRepository
	repo.PasskeyRepository
	repo.OAuthAccountRepository
	repo.ExternalIdentityRepository
	repo.APIKeyRepository
	repo.MembershipRepository
	repo.OrganizationDomainRepository
	repo.SsoConnectionRepository
}

// ClaimUnverifiedAccount hands an account whose address was never proved to
// the person who has just proved it, and marks the address verified. It
// returns false without touching anything when the address was already
// verified.
//
// Anyone can register someone else's address and wait. Without this, the
// passkeys, social and SSO links, API keys, OAuth2 grants and org memberships
// they attached survive the real owner's password reset, verification click or
// first Google sign-in, and keep working afterwards. A link records only an
// issuer and a subject, not which connection made it, so SSO links are removed
// whoever made them, unless a verification link leaves those under an IdP
// that only install-wide connections point at; a connection that vouches for
// the address re-links on its next sign-in.
//
// A takeover cuts off access before it removes anything, so a session or token
// the registrant still holds cannot add a sign-in method while the claim runs.
// It cuts off access again, with a later ClaimedAt, once the password and
// sign-in methods are gone: a sign-in that checked the old password or passkey
// before its removal may have minted a session, refresh token or access token
// in between. One that finishes after the second cut-off is refused by its own
// ClaimedSince check, which sees the second stamp. Memberships are removed
// after that second cut-off, so one formed in the gap is removed too, or
// voided if the repository keeps it.
// A membership the repository refuses to remove because the account is the
// org's last owner stays, but MembershipVoidedByClaim keeps it from giving
// that org any say over the account.
//
// A takeover returns only once the wall clock has left the second ClaimedAt
// falls in. Token iat has one-second resolution, so a token issued in that
// second is refused as possibly the registrant's; waiting means every token
// issued to the owner after the claim returns is accepted.
//
// Any repository failure is returned before the address is marked verified,
// so callers must refuse the sign-in or verification rather than carry on
// with a half-cleared account.
func ClaimUnverifiedAccount(ctx context.Context, r AccountClaimRepo, u *domain.User, proof InboxProof) (bool, error) {
	if u == nil || u.EmailVerified {
		return false, nil
	}
	var claimedAt time.Time
	if proof == InboxProofTakeover {
		claimedAt = time.Now().UTC().Truncate(time.Microsecond)
		if err := cutOffPreProofAccess(ctx, r, u.ID, claimedAt); err != nil {
			return false, err
		}
		if err := removePreProofPassword(ctx, r, u.ID); err != nil {
			return false, err
		}
	}
	keepSSO := map[string]bool{}
	if proof == InboxProofConfirmation {
		var err error
		if keepSSO, err = installWideOnlyProviders(ctx, r); err != nil {
			return false, err
		}
	}
	if err := removePreProofSignInMethods(ctx, r, u.ID, keepSSO); err != nil {
		return false, err
	}
	if proof == InboxProofTakeover {
		claimedAt = stampAfter(claimedAt)
		if err := cutOffPreProofAccess(ctx, r, u.ID, claimedAt); err != nil {
			return false, err
		}
		if err := removePreProofMemberships(ctx, r, u.ID, u.Email); err != nil {
			return false, err
		}
	}
	verified := true
	now := time.Now().UTC()
	updated, err := r.UpdateUser(ctx, u.ID, domain.UpdateUser{EmailVerified: &verified, UpdatedAt: &now})
	if err != nil {
		return false, fmt.Errorf("claim account: mark email verified: %w", err)
	}
	*u = updated
	if proof == InboxProofTakeover {
		if err := waitOutSecond(ctx, claimedAt); err != nil {
			return false, err
		}
	}
	return true, nil
}

// ErrClaimedDuringSignIn is returned when an account was claimed by its
// mailbox owner while a sign-in for it ran, so the sign-in was withdrawn.
var ErrClaimedDuringSignIn = errors.New("auth: account was claimed by its mailbox owner during the sign-in")

// ClaimedSince reports whether the account u was read as has been claimed by
// its mailbox owner (ClaimUnverifiedAccount with a takeover proof) since.
//
// A sign-in reads the account, checks a password, passkey or refresh token it
// reads after that, and stores a session, token or MFA challenge. A claim
// stamps ClaimedAt before it removes any of those and stamps it again before
// its last cut-off. So a sign-in that asks once it has stored what it issues
// gets one of two outcomes: the claim's last cut-off is still to come and
// removes it, or ClaimedSince reports true and the caller withdraws it and
// refuses the sign-in. Asking before storing would leave a gap between the
// answer and the write, and comparing stamps instead of clocks keeps the
// answer exact across servers whose clocks differ.
func ClaimedSince(ctx context.Context, users repo.UserRepository, u *domain.User) (bool, error) {
	current, err := users.GetUserByID(ctx, u.ID)
	if err != nil {
		return false, fmt.Errorf("auth: re-read account after sign-in: %w", err)
	}
	return !sameInstant(current.ClaimedAt, u.ClaimedAt), nil
}

func sameInstant(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// SignInRepo is what IssueSessionUnlessClaimed reads and writes.
type SignInRepo interface {
	repo.UserRepository
	repo.SessionRepository
}

// IssueSessionUnlessClaimed issues a session for u as IssueSession does, then
// deletes it and returns ErrClaimedDuringSignIn if the account was claimed by
// its mailbox owner since u was read (see ClaimedSince). u must have been
// read before the credential the sign-in checked.
func IssueSessionUnlessClaimed(ctx context.Context, r SignInRepo, u *domain.User, ip, ua *string, ttl time.Duration) (string, *domain.Session, error) {
	raw, sess, err := IssueSession(ctx, r, u.ID, ip, ua, ttl)
	if err != nil {
		return "", nil, err
	}
	claimed, err := ClaimedSince(ctx, r, u)
	if err == nil && !claimed {
		return raw, sess, nil
	}
	_ = r.DeleteSessionByID(ctx, sess.ID)
	if err != nil {
		return "", nil, err
	}
	return "", nil, ErrClaimedDuringSignIn
}

// ExternalIdentityStillLinks reports whether the SSO link (provider,
// externalID) a sign-in went through still points at userID. A sign-in that
// reads the link before the account and has stored its session and membership
// asks this rather than ClaimedSince: a takeover claim removes every SSO link
// before its last cut-off and its membership removal, so either those are
// still to come and remove what the sign-in stored, or the link is gone here.
func ExternalIdentityStillLinks(ctx context.Context, r repo.ExternalIdentityRepository, provider, externalID, userID string) (bool, error) {
	link, err := r.GetExternalIdentityByProviderAndExternalID(ctx, provider, externalID)
	if errors.Is(err, yautherr.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("auth: re-read sso link after sign-in: %w", err)
	}
	return link != nil && link.UserID == userID, nil
}

// stampAfter returns the current time at the microsecond precision ClaimedAt
// is stored at, moved past prev if the clock has not yet left it, so the
// second cut-off's stamp always differs from the first.
func stampAfter(prev time.Time) time.Time {
	now := time.Now().UTC().Truncate(time.Microsecond)
	if !now.After(prev) {
		return prev.Add(time.Microsecond)
	}
	return now
}

func waitOutSecond(ctx context.Context, t time.Time) error {
	d := time.Until(t.Truncate(time.Second).Add(time.Second))
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("claim account: %w", ctx.Err())
	}
}

func cutOffPreProofAccess(ctx context.Context, r AccountClaimRepo, userID string, claimedAt time.Time) error {
	if _, err := r.UpdateUser(ctx, userID, domain.UpdateUser{ClaimedAt: &claimedAt, UpdatedAt: &claimedAt}); err != nil {
		return fmt.Errorf("claim account: stamp claimed_at: %w", err)
	}
	if _, err := r.DeleteUserSessions(ctx, userID); err != nil {
		return fmt.Errorf("claim account: delete sessions: %w", err)
	}
	if _, err := r.RevokeAllUserRefreshTokens(ctx, userID); err != nil {
		return fmt.Errorf("claim account: revoke refresh tokens: %w", err)
	}
	if _, err := r.DeleteConsentsByUserID(ctx, userID); err != nil {
		return fmt.Errorf("claim account: delete oauth2 consents: %w", err)
	}
	return nil
}

func removePreProofPassword(ctx context.Context, r AccountClaimRepo, userID string) error {
	if err := r.DeletePassword(ctx, userID); err != nil {
		return fmt.Errorf("claim account: delete password: %w", err)
	}
	if _, err := r.TrimPasswordHistory(ctx, userID, 0); err != nil {
		return fmt.Errorf("claim account: clear password history: %w", err)
	}
	return nil
}

// installWideOnlyProviders returns the ExternalIdentity.Provider values that
// install-wide connections link under and no org connection does. A link
// records only the IdP, so one under an IdP an org connection also points at
// may have been made through the org's connection.
func installWideOnlyProviders(ctx context.Context, r AccountClaimRepo) (map[string]bool, error) {
	conns, err := r.ListAllSsoConnections(ctx)
	if err != nil {
		return nil, fmt.Errorf("claim account: list sso connections: %w", err)
	}
	installWide := map[string]bool{}
	orgOwned := map[string]bool{}
	for _, c := range conns {
		if c == nil {
			continue
		}
		provider := c.ExternalIdentityProvider()
		if provider == "" {
			continue
		}
		if c.OrganizationID == "" {
			installWide[provider] = true
		} else {
			orgOwned[provider] = true
		}
	}
	for provider := range orgOwned {
		delete(installWide, provider)
	}
	return installWide, nil
}

func removePreProofSignInMethods(ctx context.Context, r AccountClaimRepo, userID string, keepSSO map[string]bool) error {
	passkeys, err := r.GetPasskeysByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("claim account: list passkeys: %w", err)
	}
	for _, pk := range passkeys {
		if err := r.DeletePasskey(ctx, pk.ID); err != nil {
			return fmt.Errorf("claim account: delete passkey: %w", err)
		}
	}
	oauthLinks, err := r.GetOAuthAccountsByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("claim account: list oauth links: %w", err)
	}
	for _, link := range oauthLinks {
		if err := r.DeleteOAuthAccount(ctx, link.ID); err != nil {
			return fmt.Errorf("claim account: delete oauth link: %w", err)
		}
	}
	ssoLinks, err := r.ListExternalIdentitiesByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("claim account: list sso links: %w", err)
	}
	for _, link := range ssoLinks {
		if keepSSO[link.Provider] {
			continue
		}
		if err := r.DeleteExternalIdentity(ctx, link.ID); err != nil {
			return fmt.Errorf("claim account: delete sso link: %w", err)
		}
	}
	keys, err := r.ListAPIKeysByUserID(ctx, userID)
	if err != nil {
		return fmt.Errorf("claim account: list api keys: %w", err)
	}
	for _, k := range keys {
		if err := r.DeleteAPIKey(ctx, k.ID); err != nil {
			return fmt.Errorf("claim account: delete api key: %w", err)
		}
	}
	return nil
}

func removePreProofMemberships(ctx context.Context, r AccountClaimRepo, userID, email string) error {
	memberships, err := r.ListMembershipsByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("claim account: list memberships: %w", err)
	}
	for _, m := range memberships {
		vouches, err := VerifiedDomainCoversEmail(ctx, r, m.OrganizationID, email)
		if err != nil {
			return fmt.Errorf("claim account: domain lookup: %w", err)
		}
		if vouches {
			continue
		}
		if err := r.DeleteMembership(ctx, m.ID); err != nil && !errors.Is(err, yautherr.ErrOwnerProtected) {
			return fmt.Errorf("claim account: delete membership: %w", err)
		}
	}
	return nil
}

// MembershipVoidedByClaim reports whether m, one of u's memberships, gives
// its org no say over the account: it was formed before the account was
// claimed by its mailbox owner (domain.User.PredatesClaim), in an org that has
// not verified the domain of the account's address. Whoever registered the
// address could have founded or joined such an org, so neither its SSO
// connection nor its SCIM client may act on the account through it. A
// membership in an org whose verified domain covers the address is one the
// claim keeps on purpose, and keeps its authority.
func MembershipVoidedByClaim(ctx context.Context, lookup repo.OrganizationDomainRepository, u *domain.User, m *domain.Membership) (bool, error) {
	if u == nil || m == nil || !u.PredatesClaim(m.CreatedAt) {
		return false, nil
	}
	covers, err := VerifiedDomainCoversEmail(ctx, lookup, m.OrganizationID, u.Email)
	if err != nil {
		return false, err
	}
	return !covers, nil
}

// ConnectionVouchesForAddress reports whether an SSO connection's word on an
// address is proof that the person signing in owns it: the connection is
// install-wide (wired by the operator), or its organization has proved by DNS
// that it owns the address's domain. An org-owned connection to an IdP of the
// org admin's choosing can assert any address, so without the domain proof it
// may neither create an account for an address nor take over one whose
// address was never proved.
func ConnectionVouchesForAddress(ctx context.Context, lookup repo.OrganizationDomainRepository, conn *domain.SsoConnection, email string) (bool, error) {
	if conn == nil {
		return false, nil
	}
	if conn.OrganizationID == "" {
		return true, nil
	}
	return VerifiedDomainCoversEmail(ctx, lookup, conn.OrganizationID, email)
}

// ErrConnectionCannotVouch is returned by ClaimUnverifiedAccountForConnection
// when the connection may not speak for an account whose address was never
// proved.
var ErrConnectionCannotVouch = errors.New("auth: sso connection cannot vouch for this address")

// ConnectionClaimRepo is what ClaimUnverifiedAccountForConnection reads and
// writes.
type ConnectionClaimRepo interface {
	AccountClaimRepo
	repo.OrganizationDomainRepository
}

// ClaimUnverifiedAccountForConnection is the gate both SSO plugins run before
// adopting an existing account. A verified account is left to the caller's
// other binding checks. An unverified one may be adopted only through a
// connection that vouches for its address, and is then claimed by takeover; a
// connection that cannot vouch is refused with ErrConnectionCannotVouch even
// when the account is a member of its org, because whoever registered the
// address could have accepted that membership.
func ClaimUnverifiedAccountForConnection(ctx context.Context, r ConnectionClaimRepo, conn *domain.SsoConnection, u *domain.User) error {
	if u == nil || u.EmailVerified {
		return nil
	}
	vouches, err := ConnectionVouchesForAddress(ctx, r, conn, u.Email)
	if err != nil {
		return err
	}
	if !vouches {
		return ErrConnectionCannotVouch
	}
	_, err = ClaimUnverifiedAccount(ctx, r, u, InboxProofTakeover)
	return err
}
