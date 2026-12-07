package repo

import (
	"context"
	"encoding/json"
	"time"

	"github.com/yackey-labs/yauth/domain"
)

// Lookup methods that return (*T, error) MUST return (nil, yauth.ErrNotFound)
// when no row matches; backends must not return (nil, nil).

// UserRepository covers user CRUD and admin listing.
type UserRepository interface {
	CreateUser(ctx context.Context, input domain.NewUser) (domain.User, error)
	GetUserByID(ctx context.Context, id string) (*domain.User, error)
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	UpdateUser(ctx context.Context, id string, changes domain.UpdateUser) (domain.User, error)
	DeleteUser(ctx context.Context, id string) error

	// AnyUserExists reports whether at least one user row exists.
	AnyUserExists(ctx context.Context) (bool, error)

	// SetUserMustChangePassword sets or clears the user's
	// must_change_password flag — the "forced password change on first
	// sign-in" primitive. Apps/admins/seeds set it true when provisioning a
	// credential out-of-band; the email-password change/reset handlers clear
	// it (false) on a successful password change. Returns
	// yautherr.ErrNotFound when no user matches userID.
	SetUserMustChangePassword(ctx context.Context, userID string, must bool) error

	// ListUsers returns a page of users plus the total matching the (optional)
	// case-insensitive search filter. An empty search string disables the filter.
	ListUsers(ctx context.Context, search string, limit, offset int) ([]*domain.User, int64, error)
}

// SessionRepository covers session create/lookup/revocation and admin listing.
type SessionRepository interface {
	CreateSession(ctx context.Context, input domain.NewSession) error
	GetSessionByID(ctx context.Context, id string) (*domain.Session, error)
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (*domain.Session, error)
	DeleteSession(ctx context.Context, tokenHash string) (bool, error)
	DeleteSessionByID(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) (int64, error)
	DeleteOtherUserSessions(ctx context.Context, userID, keepTokenHash string) (int64, error)
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error)
	ListSessions(ctx context.Context, filters domain.ListSessionsFilters) ([]*domain.Session, int64, error)

	// SetSessionActiveOrg updates the session's active_org_id column
	// (nil clears it). Returns yautherr.ErrNotFound when the session
	// row does not exist. yauth Rust #89 / Go #15.
	SetSessionActiveOrg(ctx context.Context, sessionID string, activeOrgID *string) error
}

// PasswordRepository covers password hash storage.
type PasswordRepository interface {
	UpsertPassword(ctx context.Context, input domain.NewPassword) error
	GetPasswordByUserID(ctx context.Context, userID string) (*domain.Password, error)
	// DeletePassword removes the user's password so it can no longer sign in.
	// Idempotent: a user with no password returns nil.
	DeletePassword(ctx context.Context, userID string) error
	// ReplacePassword stores input's hash only if the user's stored hash is
	// still currentHash, and reports whether it did. It returns false, with
	// nothing stored, when the password was removed or changed since
	// currentHash was read.
	ReplacePassword(ctx context.Context, input domain.NewPassword, currentHash string) (bool, error)
}

// PasswordHistoryRepository covers per-user password-reuse history. The
// password-policy check queries the most-recent N rows; rotation is
// driven by the password-rotating handler (register/change/reset)
// recording the previous hash before it overwrites yauth_passwords.
type PasswordHistoryRepository interface {
	AppendPasswordHistory(ctx context.Context, input domain.NewPasswordHistory) error
	// GetPasswordHistory returns at most n most-recent rows (newest
	// first) for userID. n<=0 returns an empty slice without querying.
	GetPasswordHistory(ctx context.Context, userID string, n int) ([]*domain.PasswordHistory, error)
	// TrimPasswordHistory deletes rows beyond keep most-recent for
	// userID. keep<=0 deletes every row. Returns the number deleted.
	TrimPasswordHistory(ctx context.Context, userID string, keep int) (int64, error)
}

// EmailVerificationRepository covers email-verification tokens.
type EmailVerificationRepository interface {
	CreateEmailVerification(ctx context.Context, input domain.NewEmailVerification) error
	// ConsumeEmailVerification atomically looks up the token and deletes it.
	// Returns the matched record or nil if not found / expired.
	ConsumeEmailVerification(ctx context.Context, tokenHash string) (*domain.EmailVerification, error)
	DeleteEmailVerification(ctx context.Context, id string) error
	DeleteEmailVerificationsForUser(ctx context.Context, userID string) (int64, error)
}

// PasswordResetRepository covers password-reset tokens.
type PasswordResetRepository interface {
	CreatePasswordReset(ctx context.Context, input domain.NewPasswordReset) error
	// ConsumePasswordReset atomically looks up the token and marks it used.
	// Returns the matched record or nil if not found / expired / already used.
	ConsumePasswordReset(ctx context.Context, tokenHash string) (*domain.PasswordReset, error)
	DeleteUnusedPasswordResetsForUser(ctx context.Context, userID string) (int64, error)
}

// AuditLogRepository is insert-and-list. Audit log rows are never updated or
// individually deleted — administrators query them via ListAuditLog.
type AuditLogRepository interface {
	LogAuditEvent(ctx context.Context, input domain.NewAuditLog) error
	ListAuditLog(ctx context.Context, filters domain.ListAuditFilters) ([]*domain.AuditLog, error)
}

// ChallengeRepository is an ephemeral key/value store used for CSRF, WebAuthn,
// and MFA challenges. GetChallenge is a SELECT (it does not delete on read);
// use ConsumeChallenge for the atomic single-use variant.
type ChallengeRepository interface {
	SetChallenge(ctx context.Context, key, value string, ttl time.Duration) error
	GetChallenge(ctx context.Context, key string) (*domain.Challenge, error)
	ConsumeChallenge(ctx context.Context, key string) (*domain.Challenge, error)
	DeleteChallenge(ctx context.Context, key string) error
}

// RateLimitRepository implements a fixed-window rate limit counter. Backends
// MUST be fail-open — on internal error, they should return a result whose
// Allowed field is true.
type RateLimitRepository interface {
	CheckRateLimit(ctx context.Context, key string, limit int, window time.Duration) (domain.RateLimitResult, error)
}

// RevocationRepository tracks revoked bearer-token IDs (jti) with TTLs.
type RevocationRepository interface {
	RevokeToken(ctx context.Context, jti string, ttl time.Duration) error
	IsTokenRevoked(ctx context.Context, jti string) (bool, error)
}

// MagicLinkRepository covers passwordless email login tokens.
type MagicLinkRepository interface {
	CreateMagicLink(ctx context.Context, input domain.NewMagicLink) error
	// GetUnusedMagicLinkByTokenHash returns nil if the token is missing,
	// expired, or already used.
	GetUnusedMagicLinkByTokenHash(ctx context.Context, tokenHash string) (*domain.MagicLink, error)
	// ConsumeMagicLink atomically looks up an unused, unexpired token by hash
	// and marks it used. Returns the matched record or nil if not consumable.
	ConsumeMagicLink(ctx context.Context, tokenHash string) (*domain.MagicLink, error)
	MarkMagicLinkUsed(ctx context.Context, id string) error
	DeleteMagicLink(ctx context.Context, id string) error
	DeleteUnusedMagicLinksForEmail(ctx context.Context, email string) (int64, error)
}

// PasskeyRepository covers WebAuthn / passkey credentials.
type PasskeyRepository interface {
	GetPasskeysByUserID(ctx context.Context, userID string) ([]*domain.WebauthnCredential, error)
	GetPasskeyByIDAndUser(ctx context.Context, id, userID string) (*domain.WebauthnCredential, error)
	CreatePasskey(ctx context.Context, input domain.NewWebauthnCredential) error
	UpdatePasskeyLastUsed(ctx context.Context, id string, at time.Time) error
	// UpdatePasskeyCredential replaces the stored webauthn.Credential blob and
	// stamps last_used_at, in one statement. /passkey/login/finish calls this
	// after every accepted assertion so the credential's SIGN COUNTER is
	// carried forward: WebAuthn L3 §7.2 step 24 (cloned-authenticator
	// detection) compares each assertion against the stored counter, and
	// without a write-back that counter stays frozen at its registration value
	// and the check can never fire. Returns yautherr.ErrNotFound when no row
	// has the given id.
	UpdatePasskeyCredential(ctx context.Context, id string, credential json.RawMessage, lastUsedAt time.Time) error
	DeletePasskey(ctx context.Context, id string) error
}

// TOTPRepository covers per-user TOTP secrets.
type TOTPRepository interface {
	// GetTOTPByUserID returns the user's TOTP secret. If verifiedOnly is
	// non-nil, only secrets matching the supplied verified state are returned.
	GetTOTPByUserID(ctx context.Context, userID string, verifiedOnly *bool) (*domain.TOTPSecret, error)
	CreateTOTP(ctx context.Context, input domain.NewTOTPSecret) error
	MarkTOTPVerified(ctx context.Context, id string) error
	// DeleteTOTPForUser deletes the user's TOTP secret. If verifiedOnly is
	// non-nil, only matching secrets are deleted.
	DeleteTOTPForUser(ctx context.Context, userID string, verifiedOnly *bool) (int64, error)
	// MarkTOTPUsed records step as the newest RFC 6238 time step accepted
	// for this secret, so the same code cannot be replayed within its
	// validity window (domain.TOTPSecret.LastUsedStep).
	//
	// The write is CONDITIONAL: it must only ADVANCE the counter, never
	// move it backwards, so two concurrent verifications of codes from
	// different steps cannot leave the older one recorded and re-open the
	// newer one to replay.
	//
	// A write that records nothing returns yautherr.ErrConflict. "Already
	// at or past this step" is a concurrent verifier having won the race
	// with an equal-or-newer code; "row is gone" is an enrolment deleted
	// mid-verification. A single guarded UPDATE cannot tell them apart, and
	// in both cases the caller did NOT spend the code, so it must not report
	// success: two verifications of one code that both read the counter
	// before either writes it are told apart only here.
	MarkTOTPUsed(ctx context.Context, id string, step int64) error
}

// BackupCodeRepository covers MFA recovery codes.
type BackupCodeRepository interface {
	GetUnusedBackupCodesByUserID(ctx context.Context, userID string) ([]*domain.BackupCode, error)
	CreateBackupCode(ctx context.Context, input domain.NewBackupCode) error
	MarkBackupCodeUsed(ctx context.Context, id string) error
	DeleteAllBackupCodesForUser(ctx context.Context, userID string) (int64, error)
}

// OAuthAccountRepository covers external-provider account links.
type OAuthAccountRepository interface {
	GetOAuthAccountByProviderAndProviderUserID(ctx context.Context, provider, providerUserID string) (*domain.OAuthAccount, error)
	GetOAuthAccountsByUserID(ctx context.Context, userID string) ([]*domain.OAuthAccount, error)
	GetOAuthAccountByUserAndProvider(ctx context.Context, userID, provider string) (*domain.OAuthAccount, error)
	CreateOAuthAccount(ctx context.Context, input domain.NewOAuthAccount) error
	UpdateOAuthAccountTokens(ctx context.Context, id string, accessTokenEnc, refreshTokenEnc *string, expiresAt *time.Time, updatedAt time.Time) error
	DeleteOAuthAccount(ctx context.Context, id string) error
}

// OAuthStateRepository covers CSRF-protecting OAuth authorization-flow state
// tokens; ConsumeOAuthState is a single-use lookup-and-delete.
//
// States are bearer credentials for the login flow: whoever presents the
// token completes the victim's login. Backends MUST therefore hold them as
// short-lived single-use rows — the plugins mint them with a 10-minute
// expiry, consume deletes the row atomically (a plain SELECT-then-DELETE
// would let a replay slip between the two statements), and expired rows
// never redeem.
type OAuthStateRepository interface {
	CreateOAuthState(ctx context.Context, input domain.NewOAuthState) error
	ConsumeOAuthState(ctx context.Context, state string) (*domain.OAuthState, error)
}

// RefreshTokenRepository covers JWT refresh tokens with rotation.
type RefreshTokenRepository interface {
	CreateRefreshToken(ctx context.Context, input domain.NewRefreshToken) error
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (*domain.RefreshToken, error)
	// RevokeRefreshToken revokes one token row, and must be a
	// COMPARE-AND-SWAP, not an idempotent write: revoking a row that is
	// already revoked must change nothing and return yautherr.ErrNotFound.
	// Rotation reads the row and writes it in two separate statements, so
	// that error is the only way the loser of a race between two concurrent
	// uses of one token can tell it lost — the callers in plugins/bearer and
	// plugins/oauth2server treat it as reuse and revoke the family. An
	// implementation that reports success to the second caller silently forks
	// the family into two rotatable branches that can never trip reuse
	// detection. Exercised by repo/conformance's refresh_tokens/revoke_token.
	RevokeRefreshToken(ctx context.Context, id string) error
	RevokeRefreshTokenFamily(ctx context.Context, familyID string) (int64, error)
	// RevokeAllUserRefreshTokens revokes every active refresh token for a user
	// — the instant-termination kill switch on suspend.
	RevokeAllUserRefreshTokens(ctx context.Context, userID string) (int64, error)
	// RevokeClientRefreshTokens revokes every active refresh token an OAuth2
	// client was issued, for every user. Returns how many rows it revoked.
	RevokeClientRefreshTokens(ctx context.Context, clientID string) (int64, error)
}

// APIKeyRepository covers long-lived API keys identified by prefix.
//
// Ownership invariants (yauth #91 / yauth-go #19):
//
//   - Every row has exactly one owner: NewAPIKey.UserID XOR
//     NewAPIKey.OrganizationID is non-nil. Backends MUST reject rows
//     that violate the invariant with yautherr.ErrInvalidRequest.
//   - CreateOrgAPIKey is a convenience wrapper around CreateAPIKey
//     that fills the org slot — backends may treat the two as one
//     code path, but the interface keeps the surface explicit so
//     callers cannot accidentally mint a user-scoped key when they
//     meant an org one (and vice versa).
//   - GetAPIKeyByIDAndUser MUST scope by UserID and ignore org-scoped
//     rows; GetAPIKeyByIDAndOrg is the org-scoped twin.
//   - ListAPIKeysByOrgID returns org-scoped rows only (UserID == nil).
//   - SetAPIKeyExpiry sets ExpiresAt without otherwise touching the
//     row. Used by the grace-period rotation flow; nil clears the
//     expiry.
type APIKeyRepository interface {
	CreateAPIKey(ctx context.Context, input domain.NewAPIKey) error
	GetAPIKeyByPrefix(ctx context.Context, prefix string) (*domain.APIKey, error)
	GetAPIKeyByIDAndUser(ctx context.Context, id, userID string) (*domain.APIKey, error)
	ListAPIKeysByUserID(ctx context.Context, userID string) ([]*domain.APIKey, error)
	UpdateAPIKeyLastUsed(ctx context.Context, id string, at time.Time) error
	DeleteAPIKey(ctx context.Context, id string) error

	// Org-scoped API key (service-account) methods. yauth #91 /
	// yauth-go #19.

	// GetAPIKeyByIDAndOrg looks up an org-scoped key by id and
	// owning organization. Returns yautherr.ErrNotFound when the
	// row does not exist, belongs to a different org, or is
	// user-scoped.
	GetAPIKeyByIDAndOrg(ctx context.Context, id, organizationID string) (*domain.APIKey, error)
	// ListAPIKeysByOrgID returns every org-scoped key owned by
	// organizationID in deterministic order (created_at descending).
	ListAPIKeysByOrgID(ctx context.Context, organizationID string) ([]*domain.APIKey, error)
	// SetAPIKeyExpiry overwrites the ExpiresAt column on id without
	// otherwise modifying the row. Pass nil to clear the expiry.
	// Returns yautherr.ErrNotFound when id does not exist.
	SetAPIKeyExpiry(ctx context.Context, id string, expiresAt *time.Time) error
}

// OAuth2ClientRepository covers registered OAuth2 server clients.
type OAuth2ClientRepository interface {
	CreateOAuth2Client(ctx context.Context, input domain.NewOAuth2Client) error
	GetOAuth2ClientByClientID(ctx context.Context, clientID string) (*domain.OAuth2Client, error)
	// SetOAuth2ClientBanned bans a client when bannedAt is non-nil, otherwise
	// clears the ban. Returns true if a row was updated.
	SetOAuth2ClientBanned(ctx context.Context, clientID string, bannedAt *time.Time, reason *string) (bool, error)
	// RotateOAuth2ClientPublicKey replaces the registered private_key_jwt
	// signing key. Returns true if a row was updated.
	RotateOAuth2ClientPublicKey(ctx context.Context, clientID string, publicKeyPEM *string) (bool, error)
	ListBannedOAuth2Clients(ctx context.Context) ([]*domain.OAuth2Client, error)
	// ListOAuth2Clients returns all registered clients (admin enumeration).
	ListOAuth2Clients(ctx context.Context) ([]*domain.OAuth2Client, error)
	// SetOAuth2ClientLogout updates a client's OIDC logout configuration
	// (post_logout_redirect_uris, backchannel_logout_uri, session_required).
	// Returns true if a row was updated.
	SetOAuth2ClientLogout(ctx context.Context, clientID string, postLogoutRedirectURIs json.RawMessage, backchannelLogoutURI *string, sessionRequired bool) (bool, error)
	// SetOAuth2ClientLaunchMetadata updates a client's app-launcher metadata
	// (initiate_login_uri, client_uri, logo_uri). A nil value clears the column.
	// It also marks the metadata vetted: only an administrator sets it.
	// Returns true if a row was updated.
	SetOAuth2ClientLaunchMetadata(ctx context.Context, clientID string, initiateLoginURI, clientURI, logoURI *string) (bool, error)
	// SetOAuth2ClientRedirectURIsAndScopes replaces a client's redirect_uris
	// and scopes, each a JSON array. A nil value leaves that column as it is.
	// Returns false when no client has clientID.
	SetOAuth2ClientRedirectURIsAndScopes(ctx context.Context, clientID string, redirectURIs, scopes json.RawMessage) (bool, error)
	// SetOAuth2ClientName replaces a client's display name; nil clears it. A
	// metadata document client's name comes from its document, so it is
	// never changed here. Returns false when clientID names no client or a
	// metadata document client.
	SetOAuth2ClientName(ctx context.Context, clientID string, name *string) (bool, error)
	// RotateOAuth2ClientSecret replaces a client's secret hash, so the old
	// secret stops authenticating at once. Only a confidential client that is
	// not a metadata document client has a secret to replace. Returns false
	// when no such client has clientID. Two rotations at once both succeed;
	// the later write wins, so only the secret it returned works.
	RotateOAuth2ClientSecret(ctx context.Context, clientID, secretHash string) (bool, error)
	// ListOAuth2ClientsWithBackchannelLogoutURI returns clients that registered
	// a back-channel logout endpoint, for logout_token fan-out.
	ListOAuth2ClientsWithBackchannelLogoutURI(ctx context.Context) ([]*domain.OAuth2Client, error)
	// TouchOAuth2ClientLastUsed stamps a client's last token-endpoint use, so an
	// actively-used dynamically-registered client is never swept as stale.
	TouchOAuth2ClientLastUsed(ctx context.Context, clientID string, at time.Time) error
	// PurgeStaleDynamicClients deletes dynamically-registered, public, un-banned
	// clients whose last use (or creation) predates cutoff, plus their dependent
	// rows, and revokes their refresh tokens: a metadata document client comes
	// back under the same client_id, and its old tokens must not come back with
	// it. Returns the swept client_ids. Never touches admin-provisioned clients.
	PurgeStaleDynamicClients(ctx context.Context, cutoff time.Time) ([]string, error)
	// UpsertMetadataDocumentClient creates or refreshes the row for a client
	// whose client_id is a Client ID Metadata Document URL, writing only the
	// document-derived columns and the fetch times: a ban, group gating, the
	// row id and created_at survive every refresh. The row is created marked
	// dynamically registered, so the stale-client sweep reclaims it when
	// unused. Returns yautherr.ErrConflict when a client that is not
	// document-derived already holds that client_id.
	UpsertMetadataDocumentClient(ctx context.Context, input domain.MetadataDocumentClient) (*domain.OAuth2Client, error)
}

// AuthorizationCodeRepository covers single-use OAuth2 authorization codes.
type AuthorizationCodeRepository interface {
	CreateAuthorizationCode(ctx context.Context, input domain.NewAuthorizationCode) error
	// GetAuthorizationCodeByHash returns nil if the code is expired or already
	// used.
	GetAuthorizationCodeByHash(ctx context.Context, codeHash string) (*domain.AuthorizationCode, error)
	// ConsumeAuthorizationCode atomically marks a code used and returns it.
	// Returns nil if not found / expired / already used.
	ConsumeAuthorizationCode(ctx context.Context, codeHash string) (*domain.AuthorizationCode, error)
	MarkAuthorizationCodeUsed(ctx context.Context, id string) error
	// GetUsedAuthorizationCodeByHash returns a code only once it has been
	// spent, expired or not; an unknown or still-unused code is
	// yautherr.ErrNotFound. The token endpoint calls it when a code fails to
	// consume, to tell a replay (RFC 6749 §4.1.2: revoke what the code
	// minted) from a code that never existed.
	GetUsedAuthorizationCodeByHash(ctx context.Context, codeHash string) (*domain.AuthorizationCode, error)
}

// ConsentRepository covers user-grant consent records for OAuth2 clients.
type ConsentRepository interface {
	CreateConsent(ctx context.Context, input domain.NewConsent) error
	GetConsentByUserAndClient(ctx context.Context, userID, clientID string) (*domain.Consent, error)
	UpdateConsentScopes(ctx context.Context, id string, scopes []byte) error
	// ListConsentsByUserID returns all client grants for a user, used to target
	// back-channel logout to the RPs the user actually authorized.
	ListConsentsByUserID(ctx context.Context, userID string) ([]*domain.Consent, error)
	// DeleteConsentsByUserID removes every client grant the user holds and
	// returns how many it removed, so each client asks for consent again.
	DeleteConsentsByUserID(ctx context.Context, userID string) (int64, error)
}

// DeviceCodeRepository covers OAuth2 device-authorization-grant codes.
//
// Status transitions are compare-and-swap, and every backend MUST enforce
// the same table:
//
//   - pending -> approved | consumed | denied | expired (the approval leg)
//   - approved -> consumed (the redemption leg at token time)
//   - anything else (consumed/denied/expired -> *, approved -> approved)
//     MUST change nothing and return yautherr.ErrNotFound.
//
// In particular a denied or consumed code can never flip back to approved,
// and of two concurrent approvals exactly one wins — the loser observes
// ErrNotFound rather than last-writer-winning on user_id.
type DeviceCodeRepository interface {
	CreateDeviceCode(ctx context.Context, input domain.NewDeviceCode) error
	GetDeviceCodeByUserCodePending(ctx context.Context, userCode string) (*domain.DeviceCode, error)
	GetDeviceCodeByDeviceCodeHash(ctx context.Context, deviceCodeHash string) (*domain.DeviceCode, error)
	UpdateDeviceCodeStatus(ctx context.Context, id, status string, userID *string) error
	UpdateDeviceCodeLastPolled(ctx context.Context, id string, at time.Time) error
	UpdateDeviceCodeInterval(ctx context.Context, id string, interval int) error
}

// OIDCNonceRepository covers single-use OIDC nonce records.
type OIDCNonceRepository interface {
	CreateOIDCNonce(ctx context.Context, input domain.NewOIDCNonce) error
	GetOIDCNonceByHash(ctx context.Context, nonceHash string) (*domain.OIDCNonce, error)
	DeleteOIDCNonce(ctx context.Context, id string) error
}

// AccountLockRepository covers per-user lockout tracking.
type AccountLockRepository interface {
	GetAccountLockByUserID(ctx context.Context, userID string) (*domain.AccountLock, error)
	CreateAccountLock(ctx context.Context, input domain.NewAccountLock) (domain.AccountLock, error)

	// IncrementAccountLockFailedCount bumps failed_count by one and
	// returns the POST-increment value. Implementations MUST make the
	// read-modify-write atomic — a single UPDATE ... RETURNING, or a
	// mutex-held bump — because that returned count is what decides
	// whether the lockout threshold has been crossed. Deriving it from a
	// separate earlier read (which is all the previous error-only shape
	// allowed) meant N concurrent failures each computed the same "1", so
	// a parallel guessing run never locked the account at all.
	IncrementAccountLockFailedCount(ctx context.Context, id string, updatedAt time.Time) (int, error)
	SetAccountLockState(ctx context.Context, id string, state domain.LockState, updatedAt time.Time) error
	ResetAccountLockFailedCount(ctx context.Context, id string, updatedAt time.Time) error
	AutoUnlockAccount(ctx context.Context, id string, updatedAt time.Time) error
}

// UnlockTokenRepository covers single-use account-unlock tokens.
type UnlockTokenRepository interface {
	CreateUnlockToken(ctx context.Context, input domain.NewUnlockToken) error
	GetUnlockTokenByHash(ctx context.Context, tokenHash string) (*domain.UnlockToken, error)
	// ConsumeUnlockToken atomically looks up an unexpired token and deletes it.
	// Returns nil if not found / expired.
	ConsumeUnlockToken(ctx context.Context, tokenHash string) (*domain.UnlockToken, error)
	DeleteUnlockToken(ctx context.Context, id string) error
	DeleteAllUnlockTokensForUser(ctx context.Context, userID string) (int64, error)
}

// WebhookRepository covers outbound webhook configuration.
type WebhookRepository interface {
	CreateWebhook(ctx context.Context, input domain.NewWebhook) error
	GetWebhookByID(ctx context.Context, id string) (*domain.Webhook, error)
	ListActiveWebhooks(ctx context.Context) ([]*domain.Webhook, error)
	ListWebhooks(ctx context.Context) ([]*domain.Webhook, error)
	UpdateWebhook(ctx context.Context, id string, changes domain.UpdateWebhook) (domain.Webhook, error)
	DeleteWebhook(ctx context.Context, id string) error
}

// WebhookDeliveryRepository covers webhook delivery attempts.
type WebhookDeliveryRepository interface {
	CreateWebhookDelivery(ctx context.Context, input domain.NewWebhookDelivery) error
	ListWebhookDeliveriesByWebhookID(ctx context.Context, webhookID string, limit int) ([]*domain.WebhookDelivery, error)
}

// OrganizationRepository covers Organization CRUD for the multi-tenant
// primitive (yauth Rust PR #98 / issue #87).
//
// Invariants every backend MUST honor:
//
//   - CreateOrganization MUST reject duplicate slugs (case-insensitive)
//     with yautherr.ErrConflict.
//   - GetOrganizationBySlug MUST be case-insensitive.
//   - DeleteOrganization MUST cascade, EXPLICITLY, in every backend.
//     migrate/postgres declares NO foreign keys — every child column is
//     bare TEXT — so nothing cascades in the database and each backend
//     has to spell the whole set out by hand. That set is: memberships,
//     invitations, verified domains, org-scoped API keys, the org auth
//     policy, SSO connections, and the org's groups together with their
//     group members, client group assignments and the client role
//     assignments scoped to those groups.
//     Deliberate exception: external identities are NOT cascaded, so a
//     user re-invited to a fresh org keeps the IdP link. Nothing
//     user-scoped is cascaded either (users, sessions, refresh tokens,
//     consents all survive).
//     The group half is load-bearing, not tidiness: the OAuth2 access
//     gate (UserInAssignedGroup) joins client group assignments to group
//     members and never looks at the group's organization, so a group
//     that outlives its org keeps admitting its former members to every
//     client it was assigned to — and no admin route can reach it,
//     because they all gate on an org that now 404s.
type OrganizationRepository interface {
	GetOrganizationByID(ctx context.Context, id string) (*domain.Organization, error)
	// GetOrganizationBySlug is case-insensitive on slug.
	GetOrganizationBySlug(ctx context.Context, slug string) (*domain.Organization, error)
	// CreateOrganization returns yautherr.ErrConflict when a row with
	// a matching slug (case-insensitive) already exists.
	CreateOrganization(ctx context.Context, input domain.NewOrganization) (domain.Organization, error)
	UpdateOrganization(ctx context.Context, id string, changes domain.UpdateOrganization) (domain.Organization, error)
	// DeleteOrganization removes the org and cascades to the full set
	// enumerated above (memberships, invitations, verified domains,
	// org-scoped API keys, the org policy, SSO connections, and groups
	// with their members and client group/role assignments).
	DeleteOrganization(ctx context.Context, id string) error
	// ListOrganizationsForUser returns every org the user is a member
	// of in deterministic order (created_at ascending).
	ListOrganizationsForUser(ctx context.Context, userID string) ([]*domain.Organization, error)
	// ListOrganizations returns a page of orgs plus the total matching
	// the (optional) case-insensitive search filter on name/slug.
	ListOrganizations(ctx context.Context, search string, limit, offset int) ([]*domain.Organization, int64, error)
}

// MembershipRepository covers Membership CRUD.
//
// Invariants:
//
//   - CreateMembership MUST reject duplicate (organization_id, user_id)
//     pairs with yautherr.ErrConflict.
//   - Deleting a non-existent membership returns nil (idempotent).
//   - Owner-protection (yauth #88): UpdateMembership and
//     DeleteMembership MUST refuse to demote or remove a membership
//     whose role == "owner" when it is the last owner of the org,
//     returning yautherr.ErrOwnerProtected. The transfer-ownership
//     handler is responsible for promoting the new owner before the
//     destructive op runs against the prior owner.
//   - Owner ceiling: CreateMembership and UpdateMembership MUST refuse
//     to set role == "owner" unless the payload sets
//     OwnerRoleAuthorized, returning yautherr.ErrOwnerProtected.
//     domain.NewMembership.OwnerRoleRefused and
//     domain.UpdateMembership.OwnerRoleRefused are the shared predicate
//     — call them rather than re-deriving the rule. Exactly two paths
//     set the flag: creating an organization and transfer-ownership.
//     See "the owner ceiling" on domain.UpdateMembership for why the
//     invariant lives down here rather than at each handler.
type MembershipRepository interface {
	GetMembershipByID(ctx context.Context, id string) (*domain.Membership, error)
	// GetMembershipByOrgUser returns the join row tying user to org,
	// or nil if not a member. yautherr.ErrNotFound is NOT returned —
	// "not a member" is a normal state, not an error.
	GetMembershipByOrgUser(ctx context.Context, organizationID, userID string) (*domain.Membership, error)
	CreateMembership(ctx context.Context, input domain.NewMembership) (domain.Membership, error)
	UpdateMembership(ctx context.Context, id string, changes domain.UpdateMembership) (domain.Membership, error)
	DeleteMembership(ctx context.Context, id string) error
	// ListMembershipsByOrg returns all memberships in an org.
	ListMembershipsByOrg(ctx context.Context, organizationID string) ([]*domain.Membership, error)
	// ListMembershipsByUser returns all memberships for a user (one
	// per org).
	ListMembershipsByUser(ctx context.Context, userID string) ([]*domain.Membership, error)
}

// InvitationRepository covers Invitation CRUD.
//
// Invariants:
//
//   - GetInvitationByTokenHash returns nil for expired or already
//     accepted invitations. Callers do not need to filter.
//   - MarkInvitationAccepted is single-shot — once accepted, a second
//     call returns yautherr.ErrNotFound.
type InvitationRepository interface {
	GetInvitationByID(ctx context.Context, id string) (*domain.Invitation, error)
	// GetInvitationByTokenHash returns nil for expired or already
	// accepted entries.
	GetInvitationByTokenHash(ctx context.Context, tokenHash string) (*domain.Invitation, error)
	CreateInvitation(ctx context.Context, input domain.NewInvitation) (domain.Invitation, error)
	// MarkInvitationAccepted stamps accepted_at and returns the
	// updated row. Returns yautherr.ErrNotFound if the invitation was
	// already accepted, has expired, or does not exist.
	MarkInvitationAccepted(ctx context.Context, id string, acceptedAt time.Time) (domain.Invitation, error)
	DeleteInvitation(ctx context.Context, id string) error
	// ListPendingInvitationsForOrg returns invitations that are neither
	// accepted nor expired for the given org.
	ListPendingInvitationsForOrg(ctx context.Context, organizationID string) ([]*domain.Invitation, error)
}

// OrganizationDomainRepository covers OrganizationDomain CRUD plus the
// atomic verification-state transition. Port of yauth Rust #90.
//
// Invariants every backend MUST honor:
//
//   - A claim proves nothing until it is verified, so several
//     organizations may hold a claim on the same domain. At most one claim
//     per domain may be verified.
//   - CreateOrganizationDomain MUST reject, with yautherr.ErrConflict, a
//     claim on a domain (case-insensitive) that the same organization
//     already claims or that any organization holds verified.
//   - GetOrganizationDomainByDomain is case-insensitive and MUST match
//     against the canonical lowercase form. With several claims it returns
//     the verified one, else the oldest.
//   - SetOrganizationDomainVerification atomically updates
//     (status, verified_at, last_checked_at, updated_at), and MUST return
//     yautherr.ErrConflict rather than mark a claim verified while another
//     claim on the same domain is verified.
//   - DeleteOrganizationDomain is idempotent — a non-existent id
//     returns nil.
//   - Deleting an Organization cascades to its domain rows (FK ON
//     DELETE CASCADE / explicit in memrepo).
type OrganizationDomainRepository interface {
	// CreateOrganizationDomain returns yautherr.ErrConflict when the
	// organization already claims the domain or another organization holds
	// it verified (case-insensitive).
	CreateOrganizationDomain(ctx context.Context, input domain.NewOrganizationDomain) (domain.OrganizationDomain, error)
	GetOrganizationDomainByID(ctx context.Context, id string) (*domain.OrganizationDomain, error)
	// GetOrganizationDomainByDomain is case-insensitive on the
	// domain key and prefers the verified claim, then the oldest. Returns
	// (nil, yautherr.ErrNotFound) when no row matches.
	GetOrganizationDomainByDomain(ctx context.Context, domainStr string) (*domain.OrganizationDomain, error)
	// ListOrganizationDomainsByOrg returns every domain row for orgID
	// in deterministic order (created_at ascending, id ascending).
	ListOrganizationDomainsByOrg(ctx context.Context, organizationID string) ([]*domain.OrganizationDomain, error)
	// ListVerifiedAutoJoinOrganizationDomains returns every verified
	// row whose Domain matches domainStr (case-insensitive) AND has
	// AutoJoinOnSignup = true. Order is created_at ascending. Only one
	// claim per domain can be verified, so this returns 0 or 1 row.
	ListVerifiedAutoJoinOrganizationDomains(ctx context.Context, domainStr string) ([]*domain.OrganizationDomain, error)
	// UpdateOrganizationDomain applies a partial update. Returns
	// yautherr.ErrNotFound when no row matches id.
	UpdateOrganizationDomain(ctx context.Context, id string, changes domain.UpdateOrganizationDomain) (domain.OrganizationDomain, error)
	// SetOrganizationDomainVerification atomically updates the
	// verification triple (status, verified_at, last_checked_at) and
	// bumps updated_at to now. verifiedAt is when DNS last proved the
	// claim, nil if it never has; a failed check carries the earlier time
	// forward, so it may be non-nil with any status. Returns
	// yautherr.ErrNotFound when no row matches id, and yautherr.ErrConflict
	// when marking it verified while another claim on the domain is.
	SetOrganizationDomainVerification(ctx context.Context, id string, status domain.DomainStatus, verifiedAt *time.Time, lastCheckedAt time.Time) (domain.OrganizationDomain, error)
	// DeleteOrganizationDomain is idempotent.
	DeleteOrganizationDomain(ctx context.Context, id string) error
}

// WebhookRetryRepository covers persisted webhook retries — the
// crash-safe queue that survives process restarts. ClaimDueRetries is
// the linchpin: it MUST atomically remove each returned row from the
// pool of rows other claimers can see, so two dispatchers running
// against the same DB never run the same retry twice. Backends use
// SELECT ... FOR UPDATE SKIP LOCKED on PostgreSQL and a transaction-
// scoped delete-then-return on SQLite/in-memory.
type WebhookRetryRepository interface {
	CreateScheduledRetry(ctx context.Context, input domain.NewScheduledWebhookRetry) error
	// ClaimDueRetries returns up to limit rows whose NotBefore <= now,
	// removing them from the table so a parallel claimer cannot pick
	// them up. The caller is responsible for re-persisting a fresh row
	// if the retry fails again.
	ClaimDueRetries(ctx context.Context, now time.Time, limit int) ([]*domain.ScheduledWebhookRetry, error)
	DeleteScheduledRetry(ctx context.Context, id string) error
}

// OrganizationPolicyRepository covers per-org auth-policy CRUD. Port of
// yauth Rust #92.
//
// Invariants:
//
//   - There is at most one row per organization. CreateOrganizationPolicy
//     MUST reject a duplicate organization_id with yautherr.ErrConflict.
//   - GetOrganizationPolicy returns (nil, yautherr.ErrNotFound) when no
//     row exists. "No row" is a normal state (the org inherits global
//     defaults wholesale); callers must treat ErrNotFound as such.
//   - UpsertOrganizationPolicy is the convenience helper used by the
//     PATCH handler: it creates the row if absent or applies a partial
//     update if present, returning the post-state.
//   - Deleting an Organization MUST cascade to its policy row (FK ON
//     DELETE CASCADE in SQL backends; explicit in memrepo).
type OrganizationPolicyRepository interface {
	// GetOrganizationPolicy returns the per-org policy. Returns
	// (nil, yautherr.ErrNotFound) when no row exists.
	GetOrganizationPolicy(ctx context.Context, organizationID string) (*domain.OrganizationPolicy, error)
	// CreateOrganizationPolicy returns yautherr.ErrConflict on a
	// duplicate organization_id.
	CreateOrganizationPolicy(ctx context.Context, input domain.NewOrganizationPolicy) (domain.OrganizationPolicy, error)
	// UpdateOrganizationPolicy applies a partial update. Returns
	// yautherr.ErrNotFound when no row matches organizationID.
	UpdateOrganizationPolicy(ctx context.Context, organizationID string, changes domain.UpdateOrganizationPolicy) (domain.OrganizationPolicy, error)
	// UpsertOrganizationPolicy creates the policy row when missing or
	// applies the partial update when present. Returns the post-state.
	UpsertOrganizationPolicy(ctx context.Context, organizationID string, changes domain.UpdateOrganizationPolicy) (domain.OrganizationPolicy, error)
	// DeleteOrganizationPolicy is idempotent — a non-existent row
	// returns nil.
	DeleteOrganizationPolicy(ctx context.Context, organizationID string) error
}

// SsoConnectionRepository covers SsoConnection CRUD for the OIDC client
// (and future SAML SP) federated-sign-in path. Port of yauth Rust #93.
//
// Invariants every backend MUST honor:
//
//   - Each row is owned by exactly one organization_id; the create path
//     does NOT enforce uniqueness on (org_id, name) — admins may want
//     two connections (e.g. staging + prod IdPs) per org.
//   - Deleting an Organization MUST cascade to its SsoConnection rows,
//     explicitly, in every backend: migrate/postgres declares no foreign
//     keys, so DeleteOrganization performs the delete itself. A surviving
//     connection is exploitable rather than merely untidy — the login
//     path resolves a connection by id and only checks Status == active,
//     never the org, so a federated sign-in into a deleted organization
//     still starts, and no admin route can disable the row because they
//     all gate on an org that now 404s.
//   - GetSsoConnectionByID returns (nil, yautherr.ErrNotFound) when no
//     row matches; backends must not return (nil, nil).
//   - ListSsoConnectionsByOrg returns rows in deterministic order
//     (created_at ascending) and includes every status (draft / active /
//     disabled) — filtering by status is the caller's job.
//   - UpdateSsoConnection applies a partial update; nil-pointer fields
//     are left untouched.
type SsoConnectionRepository interface {
	CreateSsoConnection(ctx context.Context, input domain.NewSsoConnection) (domain.SsoConnection, error)
	GetSsoConnectionByID(ctx context.Context, id string) (*domain.SsoConnection, error)
	ListSsoConnectionsByOrg(ctx context.Context, organizationID string) ([]*domain.SsoConnection, error)
	// ListAllSsoConnections returns every connection across all orgs. Used by
	// the federated-logout receivers (OIDC Back-Channel Logout / SAML SLO) to
	// match an inbound logout against the connection it belongs to by
	// issuer/entity-id, since those requests are unsolicited and carry no org.
	ListAllSsoConnections(ctx context.Context) ([]*domain.SsoConnection, error)
	UpdateSsoConnection(ctx context.Context, id string, changes domain.UpdateSsoConnection) (domain.SsoConnection, error)
	// DeleteSsoConnection is idempotent — a non-existent id returns nil.
	DeleteSsoConnection(ctx context.Context, id string) error
}

// ExternalIdentityRepository covers the (provider, external_id) →
// user_id join used by the OIDC client to resolve a federated id_token
// to a yauth user. Port of yauth Rust #93.
//
// Invariants:
//
//   - The (provider, external_id) pair is unique across the table.
//     CreateExternalIdentity returns yautherr.ErrConflict on a
//     duplicate pair.
//   - Deleting a User MUST cascade to its ExternalIdentity rows (FK ON
//     DELETE CASCADE in SQL backends; explicit in memrepo).
//   - GetExternalIdentityByProviderAndExternalID returns
//     (nil, yautherr.ErrNotFound) on miss.
//   - UpdateExternalIdentityLastLogin stamps LastLoginAt without
//     touching any other column. Used on every successful SSO login.
type ExternalIdentityRepository interface {
	CreateExternalIdentity(ctx context.Context, input domain.NewExternalIdentity) (domain.ExternalIdentity, error)
	GetExternalIdentityByProviderAndExternalID(ctx context.Context, provider, externalID string) (*domain.ExternalIdentity, error)
	ListExternalIdentitiesByUser(ctx context.Context, userID string) ([]*domain.ExternalIdentity, error)
	UpdateExternalIdentityLastLogin(ctx context.Context, id string, at time.Time) error
	DeleteExternalIdentity(ctx context.Context, id string) error
}

// SsoLoginStateRepository covers the short-lived state row that ties an
// outbound /sso/login redirect to its eventual /sso/callback. Single-
// use: ConsumeSsoLoginState atomically looks up the row and deletes it.
//
// Like OAuth states these rows are bearer credentials for the login flow
// (state token, PKCE verifier, nonce). Backends MUST hold them as
// short-lived single-use rows — the plugins mint them with a 10-minute
// expiry, consume is a single atomic DELETE ... RETURNING (a
// SELECT-then-DELETE would let a replay slip between the two statements),
// and expired rows never redeem. A full hash-at-rest migration was
// considered and deliberately deferred: the lookup keys could be hashed
// with a backwards-compatible dual-read, but the PKCE verifier and nonce
// payloads must be returned verbatim to the IdP exchange, so hashing
// them would require plugin changes; the 10-minute single-use envelope
// above is the agreed containment instead.
type SsoLoginStateRepository interface {
	CreateSsoLoginState(ctx context.Context, input domain.NewSsoLoginState) error
	// ConsumeSsoLoginState atomically looks up the state token and
	// deletes it. Returns the matched record or nil if not found /
	// expired / already consumed.
	ConsumeSsoLoginState(ctx context.Context, state string) (*domain.SsoLoginState, error)
}

// GroupRepository covers organization-scoped groups, their membership, and
// OAuth2 client (application) group assignments used for access enforcement.
type GroupRepository interface {
	CreateGroup(ctx context.Context, input domain.NewGroup) (domain.Group, error)
	GetGroupByID(ctx context.Context, id string) (*domain.Group, error)
	GetGroupByOrgAndName(ctx context.Context, orgID, name string) (*domain.Group, error)
	GetGroupByOrgAndExternalID(ctx context.Context, orgID, externalID string) (*domain.Group, error)
	ListGroupsByOrg(ctx context.Context, orgID string) ([]*domain.Group, error)
	UpdateGroup(ctx context.Context, id string, changes domain.UpdateGroup) (domain.Group, error)
	// DeleteGroup removes the group AND cascades to its group members,
	// its client group assignments and the client role assignments
	// scoped to it (role assignments with a nil GroupID are direct user
	// grants and MUST survive). Dropping only the group row leaves the
	// assignment rows that UserInAssignedGroup actually reads, so the
	// group keeps granting access while being invisible to every admin
	// read that joins the groups table. Idempotent: deleting a group
	// that does not exist returns nil, not ErrNotFound — callers that
	// need a 404 pre-load the group themselves.
	DeleteGroup(ctx context.Context, id string) error

	// AddGroupMember is idempotent (re-adding an existing member is a no-op).
	// The caller is responsible for enforcing that the user belongs to the
	// group's organization.
	AddGroupMember(ctx context.Context, groupID, userID string, now time.Time) error
	RemoveGroupMember(ctx context.Context, groupID, userID string) error
	ListGroupMembers(ctx context.Context, groupID string) ([]*domain.User, error)
	ListGroupsForUser(ctx context.Context, orgID, userID string) ([]*domain.Group, error)
	// ListGroupNamesForUser returns the distinct names of every group the user
	// belongs to, across all organizations — used to populate the OIDC
	// "groups" claim. A group is skipped while the user's membership in the
	// group's organization exists but is not active; a user with no
	// membership row in that organization still gets the group.
	ListGroupNamesForUser(ctx context.Context, userID string) ([]string, error)
	IsGroupMember(ctx context.Context, groupID, userID string) (bool, error)

	// AssignClientGroup is idempotent. UnassignClientGroup is a no-op when the
	// assignment is absent.
	AssignClientGroup(ctx context.Context, clientID, groupID string, now time.Time) error
	UnassignClientGroup(ctx context.Context, clientID, groupID string) error
	ListClientGroups(ctx context.Context, clientID string) ([]*domain.Group, error)
	// UserInAssignedGroup reports whether userID is a member of any group
	// assigned to clientID — the /authorize enforcement check. Groups are
	// skipped under the same membership-status rule as ListGroupNamesForUser.
	UserInAssignedGroup(ctx context.Context, clientID, userID string) (bool, error)

	// SetClientEnforceGroupAssignment toggles the per-client access gate.
	SetClientEnforceGroupAssignment(ctx context.Context, clientID string, enforce bool) error

	// --- client (per-app) roles ---
	AssignClientRole(ctx context.Context, input domain.NewClientRoleAssignment) error
	UnassignClientRole(ctx context.Context, assignmentID string) error
	ListClientRoleAssignments(ctx context.Context, clientID string) ([]*domain.ClientRoleAssignment, error)
	// ResolveUserRolesForClient returns the distinct role names granted to the
	// user on the client, directly and via the user's groups — the per-app
	// "roles" claim. Group grants follow the membership-status rule of
	// ListGroupNamesForUser; direct grants do not depend on membership.
	ResolveUserRolesForClient(ctx context.Context, clientID, userID string) ([]string, error)
}

// Repository is the union of all repositories. Backends implement this.
type Repository interface {
	UserRepository
	SessionRepository
	PasswordRepository
	PasswordHistoryRepository
	EmailVerificationRepository
	PasswordResetRepository
	AuditLogRepository
	ChallengeRepository
	RateLimitRepository
	RevocationRepository
	MagicLinkRepository
	PasskeyRepository
	TOTPRepository
	BackupCodeRepository
	OAuthAccountRepository
	OAuthStateRepository
	RefreshTokenRepository
	APIKeyRepository
	OAuth2ClientRepository
	AuthorizationCodeRepository
	ConsentRepository
	DeviceCodeRepository
	OIDCNonceRepository
	AccountLockRepository
	UnlockTokenRepository
	WebhookRepository
	WebhookDeliveryRepository
	WebhookRetryRepository
	OrganizationRepository
	MembershipRepository
	InvitationRepository
	OrganizationDomainRepository
	OrganizationPolicyRepository
	SsoConnectionRepository
	ExternalIdentityRepository
	SsoLoginStateRepository
	GroupRepository
}
