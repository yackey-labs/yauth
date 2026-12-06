package domain

import "time"

// User is a registered account.
type User struct {
	ID            string
	Email         string
	DisplayName   *string
	EmailVerified bool
	Role          string
	Banned        bool
	BannedReason  *string
	BannedUntil   *time.Time
	// SuspendedAt globally disables the account (offboarding) — distinct from
	// Banned, which is for security incidents. A suspended user cannot log in,
	// receive tokens, or pass auth resolution; the account is retained.
	SuspendedAt     *time.Time
	SuspendedReason *string
	// ActivatesAt schedules a start: while it is in the future the user is
	// "staged" and cannot authenticate yet (onboarding ahead of a start date).
	ActivatesAt *time.Time
	// MustChangePassword marks a credential that was provisioned out-of-band
	// (admin/seed/bootstrap) and must be rotated by the user before it is
	// trusted — the "forced password change on first sign-in" primitive. yauth
	// surfaces it on the resolved AuthUser and clears it automatically when the
	// user changes or resets their password; it does NOT itself block
	// authentication. Enforcement (gate/redirect) is the consuming app's choice.
	MustChangePassword bool
	// ClaimedAt is when the person who proved the mailbox took over an
	// account whose address had never been proved (auth.ClaimUnverifiedAccount
	// with a takeover proof). Bearer access tokens issued at or before it no
	// longer authenticate, and org memberships formed before it no longer let
	// that org's SSO connection sign in to the account. Nil for an account
	// that was never claimed.
	ClaimedAt *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Staged reports whether the user has a scheduled start still in the future.
func (u User) Staged(now time.Time) bool {
	return u.ActivatesAt != nil && now.Before(*u.ActivatesAt)
}

// CanAuthenticate reports whether the user may currently sign in or receive
// tokens: not banned, not suspended, and past any scheduled start.
func (u User) CanAuthenticate(now time.Time) bool {
	return !u.Banned && u.SuspendedAt == nil && !u.Staged(now)
}

// PredatesClaim reports whether something issued or formed at t comes from
// before the account was claimed, and so may belong to whoever held the
// account before its mailbox was proved. Always false for an account that was
// never claimed.
func (u User) PredatesClaim(t time.Time) bool {
	return u.ClaimedAt != nil && !t.After(*u.ClaimedAt)
}

// NewUser is the input for creating a user.
type NewUser struct {
	ID                 string
	Email              string
	DisplayName        *string
	EmailVerified      bool
	Role               string
	Banned             bool
	BannedReason       *string
	BannedUntil        *time.Time
	SuspendedAt        *time.Time
	SuspendedReason    *string
	ActivatesAt        *time.Time
	MustChangePassword bool
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// UpdateUser is a partial update payload; nil fields are unchanged.
type UpdateUser struct {
	Email           *string
	DisplayName     **string
	EmailVerified   *bool
	Role            *string
	Banned          *bool
	BannedReason    **string
	BannedUntil     **time.Time
	SuspendedAt     **time.Time
	SuspendedReason **string
	ActivatesAt     **time.Time
	// ClaimedAt stamps User.ClaimedAt. There is no way to clear it.
	ClaimedAt *time.Time
	UpdatedAt *time.Time
}
