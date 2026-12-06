package lockout

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/events"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

// loginEventHandler is the events.Handler the lockout plugin registers
// with the host. It intercepts login.attempt to short-circuit a login
// request when an account is currently locked, increments the failure
// counter on login.failed, and resets it on login.succeeded and
// password.reset.
type loginEventHandler struct {
	cfg  Config
	host plugin.PluginHost
}

// Handle implements events.Handler.
func (h *loginEventHandler) Handle(ctx context.Context, e events.AuthEvent) (events.Decision, error) {
	switch e.Type {
	case events.EventLoginAttempt:
		return h.onAttempt(ctx, e)
	case events.EventLoginFailed:
		return h.onFailed(ctx, e)
	case events.EventLoginSucceeded:
		return h.onSucceeded(ctx, e)
	case events.EventPasswordReset:
		return h.onPasswordReset(ctx, e)
	}
	return events.Continue(), nil
}

// resolveUserID maps an event onto the user ID the lockout state is keyed
// on. Most events carry UserID directly; login.attempt carries only Email
// (the password compare hasn't happened yet) so we look the user up.
func (h *loginEventHandler) resolveUserID(ctx context.Context, e events.AuthEvent) (string, bool) {
	if e.UserID != nil && *e.UserID != "" {
		return *e.UserID, true
	}
	if e.Email == nil || *e.Email == "" {
		return "", false
	}
	u, err := h.host.Repo().GetUserByEmail(ctx, *e.Email)
	if err != nil || u == nil {
		return "", false
	}
	return u.ID, true
}

// onAttempt blocks the login if the user already has an active lock.
func (h *loginEventHandler) onAttempt(ctx context.Context, e events.AuthEvent) (events.Decision, error) {
	uid, ok := h.resolveUserID(ctx, e)
	if !ok {
		return events.Continue(), nil
	}
	lock, err := h.host.Repo().GetAccountLockByUserID(ctx, uid)
	if err != nil || lock == nil {
		return events.Continue(), nil
	}
	if lock.LockedUntil != nil && lock.LockedUntil.UTC().After(time.Now().UTC()) {
		return lockedDecision(e), nil
	}
	// If the lock window has elapsed, clear it lazily and reset counter
	// so this login can proceed clean — but only when AutoUnlock is on.
	// AutoUnlock=false means an admin must POST /unlock; the cooldown
	// timer alone is not enough to clear the lock.
	if lock.LockedUntil != nil {
		if !h.cfg.autoUnlock() {
			return lockedDecision(e), nil
		}
		now := time.Now().UTC()
		_ = h.host.Repo().AutoUnlockAccount(ctx, lock.ID, now)
		_ = h.host.Repo().ResetAccountLockFailedCount(ctx, lock.ID, now)
	}
	return events.Continue(), nil
}

// unprovenLoginRefusal is the refusal the anonymous email+password logins
// (email-password's /login, bearer's /token) give an unknown address or a
// wrong password. A locked account is refused with exactly this to a caller
// who has proved nothing.
const unprovenLoginRefusal = "invalid email or password"

// lockedDecision is how a locked account is refused, which depends on what
// the caller has proved.
//
// A login.attempt that carries a UserID comes from a flow that has already
// established the identity — a session, a consumed link, a passkey, an
// external IdP — so telling that caller the account is locked reveals
// nothing and explains the refusal.
//
// A login.attempt that names the account only by an email the caller typed
// comes from an anonymous password login. Locking an account takes nothing
// but a few wrong guesses at its address, so a distinct "Account locked"
// there tells anyone which addresses have accounts. That caller gets the
// unknown-address answer instead, after the same Argon2id work that branch
// pays, so neither the body nor the response time differs. The right password
// is refused the same way: the lock still holds, it is just not announced.
func lockedDecision(e events.AuthEvent) events.Decision {
	if e.UserID != nil && *e.UserID != "" {
		return events.Block(http.StatusTooManyRequests, "Account locked")
	}
	_ = auth.DummyVerify("")
	return events.Block(http.StatusUnauthorized, unprovenLoginRefusal)
}

// onFailed increments the failed counter and triggers a lock when the
// threshold is reached.
func (h *loginEventHandler) onFailed(ctx context.Context, e events.AuthEvent) (events.Decision, error) {
	// A refusal where no credential was ever compared is not evidence of
	// guessing, and counting it made the lock a weapon rather than a
	// defence: an unauthenticated attacker could POST /login (or /token)
	// with a junk password against a NAMED address that has no password row
	// — every SCIM / SSO / passkey / magic-link user — and the ErrNotFound
	// branch would count each one until the account was locked out of the
	// login paths it actually uses, with no password to reset its way back.
	// The same primitive existed via banned / suspended / staged /
	// email-unverified, where the refusal came from an administrative state
	// the caller had no part in.
	//
	// Only the COUNTING is skipped. onAttempt still blocks a locked account,
	// onSucceeded still clears the lock, and the bad-password branches emit
	// an unmarked login.failed of their own, so a real credential brute
	// force locks exactly as before.
	if e.AdministrativeRefusal() {
		return events.Continue(), nil
	}
	uid, ok := h.resolveUserID(ctx, e)
	if !ok {
		return events.Continue(), nil
	}
	repo := h.host.Repo()
	now := time.Now().UTC()

	lock, err := repo.GetAccountLockByUserID(ctx, uid)
	if errors.Is(err, yautherr.ErrNotFound) {
		// First failure: create a fresh lock row with FailedCount=1.
		created, cErr := repo.CreateAccountLock(ctx, domain.NewAccountLock{
			ID:          uuid.NewString(),
			UserID:      uid,
			FailedCount: 1,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
		if cErr == nil {
			// If MaxAttempts == 1, lock immediately.
			if 1 >= h.cfg.MaxAttempts {
				_ = h.applyLock(ctx, created.ID, 0, now)
			}
			return events.Continue(), nil
		}
		// Lost the race to a concurrent first failure for the same user
		// (user_id is unique). The row exists now, so fall through to the
		// atomic increment instead of dropping this failure on the floor
		// — a dropped failure is a free guess for the attacker.
		lock, err = repo.GetAccountLockByUserID(ctx, uid)
	}
	if err != nil || lock == nil {
		return events.Continue(), nil
	}

	// The count is read back FROM the increment, never computed off the
	// GetAccountLockByUserID above: that read is already stale whenever
	// another attempt on the same account is in flight. Every concurrent
	// failure used to see FailedCount=0 and compute newCount=1, so a
	// parallel guessing run drove the stored counter far past MaxAttempts
	// while `newCount >= MaxAttempts` never once held — the account was
	// simply never locked. Now each caller observes a distinct count, so
	// exactly one of them observes the threshold being crossed.
	newCount, err := repo.IncrementAccountLockFailedCount(ctx, lock.ID, now)
	if err != nil {
		return events.Continue(), nil
	}
	if newCount >= h.cfg.MaxAttempts {
		_ = h.applyLock(ctx, lock.ID, lock.LockCount, now)
	}
	return events.Continue(), nil
}

// onSucceeded clears the failure counter and any active lock.
func (h *loginEventHandler) onSucceeded(ctx context.Context, e events.AuthEvent) (events.Decision, error) {
	uid, ok := h.resolveUserID(ctx, e)
	if !ok {
		return events.Continue(), nil
	}
	h.clearLock(ctx, uid)
	return events.Continue(), nil
}

// onPasswordReset clears the lock once a reset link has been redeemed. The
// link proves control of the inbox, which is all an unlock link proves, and
// the reset retires any outstanding unlock link. Anonymous /login no longer
// announces a lock, so a locked owner's natural move is to reset the
// password; leaving the lock in place would refuse the new password with the
// same "invalid email or password" and give them no way to see why.
func (h *loginEventHandler) onPasswordReset(ctx context.Context, e events.AuthEvent) (events.Decision, error) {
	if e.UserID == nil || *e.UserID == "" {
		return events.Continue(), nil
	}
	h.clearLock(ctx, *e.UserID)
	return events.Continue(), nil
}

func (h *loginEventHandler) clearLock(ctx context.Context, uid string) {
	repo := h.host.Repo()
	lock, err := repo.GetAccountLockByUserID(ctx, uid)
	if err != nil || lock == nil {
		return
	}
	now := time.Now().UTC()
	_ = repo.ResetAccountLockFailedCount(ctx, lock.ID, now)
	if lock.LockedUntil != nil {
		_ = repo.AutoUnlockAccount(ctx, lock.ID, now)
	}
}

// applyLock writes the locked_until / lock_count update for the supplied
// lock row, given the previous lock_count. The new lock_count is
// previous+1 (capped by len(LockoutDurations)). The chosen step is
// truncated by Config.MaxLockoutDuration so a misconfigured ladder
// cannot lock an account beyond the policy ceiling.
func (h *loginEventHandler) applyLock(ctx context.Context, lockID string, prevLockCount int, now time.Time) error {
	idx := prevLockCount
	if idx >= len(h.cfg.LockoutDurations) {
		idx = len(h.cfg.LockoutDurations) - 1
	}
	if idx < 0 {
		idx = 0
	}
	step := h.cfg.LockoutDurations[idx]
	if h.cfg.MaxLockoutDuration > 0 && step > h.cfg.MaxLockoutDuration {
		step = h.cfg.MaxLockoutDuration
	}
	until := now.Add(step)
	reason := "too many failed login attempts"
	state := domain.LockState{
		LockedUntil:  &until,
		LockedReason: &reason,
		LockCount:    prevLockCount + 1,
	}
	return h.host.Repo().SetAccountLockState(ctx, lockID, state, now)
}
