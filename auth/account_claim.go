package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/repo"
)

// InboxProof says how the person who controls an account's mailbox has just
// shown up, which decides how much of what was set up before them survives.
type InboxProof int

const (
	// InboxProofConfirmation is a followed verification link. The person
	// confirming may well be the one who registered, so the password and
	// signed-in sessions stay; every other sign-in method goes.
	InboxProofConfirmation InboxProof = iota + 1
	// InboxProofTakeover is a password reset, a magic link, or a sign-in
	// through a provider that vouches for the address. The password, sessions
	// and refresh tokens go too. TOTP and backup codes stay: they never sign
	// anyone in on their own, and removing them would let a mailbox alone get
	// past a second factor.
	InboxProofTakeover
)

// AccountClaimRepo is the slice of the repository ClaimUnverifiedAccount
// writes to.
type AccountClaimRepo interface {
	repo.UserRepository
	repo.SessionRepository
	repo.PasswordRepository
	repo.RefreshTokenRepository
	repo.PasskeyRepository
	repo.OAuthAccountRepository
	repo.ExternalIdentityRepository
	repo.APIKeyRepository
}

// ClaimUnverifiedAccount hands an account whose address was never proved to
// the person who has just proved it, and marks the address verified. It
// returns false without touching anything when the address was already
// verified.
//
// Anyone can register someone else's address and wait. Without this, the
// passkeys, social and SSO links and API keys they attached survive the real
// owner's password reset, verification click or first Google sign-in, and keep
// working afterwards. A link records only an issuer and a subject, not which
// connection made it, so SSO links are removed whoever made them; a connection
// that vouches for the address re-links on its next sign-in.
//
// Any repository failure is returned before the address is marked verified,
// so callers must refuse the sign-in or verification rather than carry on
// with a half-cleared account.
func ClaimUnverifiedAccount(ctx context.Context, r AccountClaimRepo, u *domain.User, proof InboxProof) (bool, error) {
	if u == nil || u.EmailVerified {
		return false, nil
	}
	if err := removePreProofSignInMethods(ctx, r, u.ID); err != nil {
		return false, err
	}
	if proof == InboxProofTakeover {
		if err := removePreProofAccess(ctx, r, u.ID); err != nil {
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
	return true, nil
}

func removePreProofSignInMethods(ctx context.Context, r AccountClaimRepo, userID string) error {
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

func removePreProofAccess(ctx context.Context, r AccountClaimRepo, userID string) error {
	if err := r.DeletePassword(ctx, userID); err != nil {
		return fmt.Errorf("claim account: delete password: %w", err)
	}
	if _, err := r.DeleteUserSessions(ctx, userID); err != nil {
		return fmt.Errorf("claim account: delete sessions: %w", err)
	}
	if _, err := r.RevokeAllUserRefreshTokens(ctx, userID); err != nil {
		return fmt.Errorf("claim account: revoke refresh tokens: %w", err)
	}
	return nil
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
