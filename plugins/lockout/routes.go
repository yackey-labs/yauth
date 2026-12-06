package lockout

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

const unlockTokenBytes = 32

// The per-recipient unlock-mail budget, matching emailpassword's mail routes.
// See plugin.AllowRecipient for why the per-IP limiter alone lets one inbox
// absorb every sender's allowance.
const (
	maxUnlockMailsPerRecipient    = 5
	unlockMailsPerRecipientWindow = time.Hour
)

func validEmail(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	at := strings.Index(s, "@")
	return at > 0 && at < len(s)-1
}

func generateToken() (string, string, error) {
	buf := make([]byte, unlockTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("lockout: read random: %w", err)
	}
	raw := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	return raw, hex.EncodeToString(sum[:]), nil
}

func buildLink(base, raw string) string {
	if base == "" {
		return raw
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "token=" + url.QueryEscape(raw)
}

// --- POST /account/unlock (public) ---------------------------------------

type lockoutUnlockRequest struct {
	Token string   `json:"token"`
	_     struct{} `json:"-" additionalProperties:"false"`
}

// lockoutUnlockInput is the huma-native request: a typed JSON body. huma
// parses + validates it (rejecting unknown fields via
// additionalProperties:false → 422), so the request schema auto-derives — no
// StashHTTPHuma bridge.
type lockoutUnlockInput struct {
	Body lockoutUnlockRequest
}

type unlockResponse struct {
	Message string `json:"message"`
}

type unlockOutput struct {
	Body unlockResponse
}

const unlockMessage = "Account unlocked."

// registerUnlock wires POST {prefix}/account/unlock as a huma-native public
// operation. The request body is a native huma typed Body, so huma parses +
// validates it (unknown fields / malformed body → 422) and the request schema
// auto-derives. The trim/required-token check (empty token → 400) and the
// invalid-token 401 stay exactly as before.
func (p *lockoutPlugin) registerUnlock(host plugin.PluginHost, api huma.API, prefix string) {
	huma.Register(api, huma.Operation{
		OperationID: "lockout-unlock",
		Method:      http.MethodPost,
		Path:        prefix + "/account/unlock",
		Summary:     "Consume an unlock token to clear an account lock",
		Tags:        []string{"lockout"},
		Security:    []map[string][]string{}, // explicitly public
	}, func(ctx context.Context, in *lockoutUnlockInput) (*unlockOutput, error) {
		raw := strings.TrimSpace(in.Body.Token)
		if raw == "" {
			return nil, huma.Error400BadRequest("token is required")
		}

		repo := host.Repo()
		sum := sha256.Sum256([]byte(raw))
		hash := hex.EncodeToString(sum[:])

		tok, err := repo.ConsumeUnlockToken(ctx, hash)
		if err != nil || tok == nil {
			return nil, huma.Error401Unauthorized("token is invalid, expired, or already used")
		}

		// Clear the lock state for this user (if present). The unlock-token is
		// keyed on user_id, so look up the lock row by user_id.
		now := time.Now().UTC()
		if lock, err := repo.GetAccountLockByUserID(ctx, tok.UserID); err == nil && lock != nil {
			_ = repo.AutoUnlockAccount(ctx, lock.ID, now)
			_ = repo.ResetAccountLockFailedCount(ctx, lock.ID, now)
		}
		return &unlockOutput{Body: unlockResponse{Message: unlockMessage}}, nil
	})
}

// --- POST /account/request-unlock (public) -------------------------------

type lockoutUnlockReqRequest struct {
	Email string   `json:"email"`
	_     struct{} `json:"-" additionalProperties:"false"`
}

// lockoutUnlockReqInput is the huma-native request: a typed JSON body. huma
// parses + validates it (unknown fields / malformed body → 422); the request
// schema auto-derives — no StashHTTPHuma bridge.
type lockoutUnlockReqInput struct {
	Body lockoutUnlockReqRequest
}

type unlockRequestResponse struct {
	Message string `json:"message"`
}

type unlockRequestOutput struct {
	Body unlockRequestResponse
}

const unlockRequestMessage = "If the email exists, an unlock link has been sent."

// registerUnlockRequest wires POST {prefix}/account/request-unlock as a
// huma-native public operation. The request body is a native huma typed Body,
// so huma parses + validates it (unknown fields / malformed body → 422). It
// always responds 200 for an existing-or-unknown email (enumeration
// resistance) and only 400 on an email without '@'.
// rl is the rate_limit.unlock_request limiter; it is the route's only
// middleware and turns a blocked caller away before any mail is dispatched.
//
// The answer must not depend on whether the address has an account, in body
// or in time. So the request goroutine does only what is the same for every
// address: it charges the per-recipient budget (over budget is the same
// neutral 200), then hands the rest to a detached goroutine. There the
// account is looked up, every earlier unlock link is retired so at most one
// is live, the new link is minted and the mail is sent.
func (p *lockoutPlugin) registerUnlockRequest(host plugin.PluginHost, api huma.API, prefix string, rl func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID: "lockout-unlock-request",
		Method:      http.MethodPost,
		Path:        prefix + "/account/request-unlock",
		Summary:     "Email a single-use unlock token",
		Description: "Always responds 200 to prevent user enumeration.",
		Tags:        []string{"lockout"},
		Security:    []map[string][]string{}, // explicitly public
		Middlewares: huma.Middlewares{middleware.RateLimitHuma(rl)},
	}, func(ctx context.Context, in *lockoutUnlockReqInput) (*unlockRequestOutput, error) {
		email := strings.TrimSpace(strings.ToLower(in.Body.Email))
		if !validEmail(email) {
			return nil, huma.Error400BadRequest("email must contain '@'")
		}
		ack := &unlockRequestOutput{Body: unlockRequestResponse{Message: unlockRequestMessage}}

		if !plugin.AllowRecipient(ctx, host, plugin.RateLimitUnlockRequest, email, maxUnlockMailsPerRecipient, unlockMailsPerRecipientWindow) {
			return ack, nil
		}
		p.sendAsync(ctx, func(ctx context.Context) {
			p.mailUnlockLink(ctx, host, email)
		})
		return ack, nil
	})
}

// mailUnlockLink retires the account's earlier unlock links, mints a new one
// and mails it. An address with no account is a silent no-op.
func (p *lockoutPlugin) mailUnlockLink(ctx context.Context, host plugin.PluginHost, email string) {
	repo := host.Repo()
	user, err := repo.GetUserByEmail(ctx, email)
	if err != nil || user == nil {
		if err != nil && !errors.Is(err, yautherr.ErrNotFound) {
			p.logger.ErrorContext(ctx, "lockout: look up unlock recipient failed", "err", err)
		}
		return
	}

	if _, err := repo.DeleteAllUnlockTokensForUser(ctx, user.ID); err != nil {
		p.logger.ErrorContext(ctx, "lockout: retire prior unlock tokens failed", "user_id", user.ID, "err", err)
	}

	raw, hash, err := generateToken()
	if err != nil {
		p.logger.ErrorContext(ctx, "lockout: mint unlock token failed", "user_id", user.ID, "err", err)
		return
	}
	now := time.Now().UTC()
	if err := repo.CreateUnlockToken(ctx, domain.NewUnlockToken{
		ID:        uuid.NewString(),
		UserID:    user.ID,
		TokenHash: hash,
		ExpiresAt: now.Add(p.cfg.UnlockTokenTTL),
		CreatedAt: now,
	}); err != nil {
		p.logger.ErrorContext(ctx, "lockout: store unlock token failed", "user_id", user.ID, "err", err)
		return
	}

	if err := p.cfg.Mailer.SendUnlockToken(ctx, user.Email, buildLink(p.cfg.LinkBaseURL, raw)); err != nil {
		p.logger.ErrorContext(ctx, "lockout: send unlock email failed", "user_id", user.ID, "err", err)
	}
}

// --- POST /admin/users/{id}/unlock (admin force-unlock) ------------------

type adminUnlockInput struct {
	ID string `path:"id" doc:"User id"`
}

// registerAdminUnlock wires POST {prefix}/admin/users/{id}/unlock as an
// admin-gated huma-native operation (RequireAdminHuma reuses the same
// role=="admin" + cookie-session rules as the legacy mw.RequireAdmin wrapper,
// writing 401/403 problem+json on failure). It takes the {id} via a typed path
// input and parses no body. The 200 acknowledgement body matches the legacy
// handler exactly, including the "force-unlock a non-locked user still acks
// 200" behaviour.
func (p *lockoutPlugin) registerAdminUnlock(host plugin.PluginHost, api huma.API, mw *middleware.Middleware, prefix string) {
	huma.Register(api, huma.Operation{
		OperationID: "lockout-admin-unlock",
		Method:      http.MethodPost,
		Path:        prefix + "/admin/users/{id}/unlock",
		Summary:     "Force-unlock a user (admin)",
		Tags:        []string{"lockout"},
		Security:    []map[string][]string{{"sessionCookie": {}}},
		Middlewares: huma.Middlewares{middleware.RequireAdminHuma(api, mw)},
	}, func(ctx context.Context, in *adminUnlockInput) (*unlockOutput, error) {
		userID := strings.TrimSpace(in.ID)
		if userID == "" {
			return nil, huma.Error400BadRequest("user id is required")
		}
		repo := host.Repo()
		ack := &unlockOutput{Body: unlockResponse{Message: unlockMessage}}

		now := time.Now().UTC()
		lock, err := repo.GetAccountLockByUserID(ctx, userID)
		if err != nil || lock == nil {
			return ack, nil
		}
		_ = repo.AutoUnlockAccount(ctx, lock.ID, now)
		_ = repo.ResetAccountLockFailedCount(ctx, lock.ID, now)
		return ack, nil
	})
}

// --- GET /lockout/state (admin) ------------------------------------------

type lockedAccountJSON struct {
	UserID       string  `json:"user_id"`
	Email        string  `json:"email"`
	FailedCount  int     `json:"failed_count"`
	LockedUntil  *string `json:"locked_until,omitempty"`
	LockedReason *string `json:"locked_reason,omitempty"`
	LockCount    int     `json:"lock_count"`
}

type lockoutStateResponse struct {
	Locked []lockedAccountJSON `json:"locked"`
}

type lockoutStateOutput struct {
	Body lockoutStateResponse
}

// registerLockoutState wires GET {prefix}/lockout/state as an admin-gated
// huma-native operation. It returns every account currently locked or that has
// a non-zero FailedCount. The repo exposes no list endpoint for account_locks,
// so it walks the user table once and filters — O(N) over users is acceptable
// on this admin-only endpoint. The response body is byte-identical to the
// legacy handler.
func (p *lockoutPlugin) registerLockoutState(host plugin.PluginHost, api huma.API, mw *middleware.Middleware, prefix string) {
	huma.Register(api, huma.Operation{
		OperationID: "lockout-state",
		Method:      http.MethodGet,
		Path:        prefix + "/lockout/state",
		Summary:     "List currently locked accounts (admin)",
		Tags:        []string{"lockout"},
		Security:    []map[string][]string{{"sessionCookie": {}}},
		Middlewares: huma.Middlewares{middleware.RequireAdminHuma(api, mw)},
	}, func(ctx context.Context, _ *struct{}) (*lockoutStateOutput, error) {
		repo := host.Repo()

		users, _, err := repo.ListUsers(ctx, "", 1000, 0)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to list users")
		}
		now := time.Now().UTC()
		out := make([]lockedAccountJSON, 0)
		for _, u := range users {
			if u == nil {
				continue
			}
			lock, err := repo.GetAccountLockByUserID(ctx, u.ID)
			if err != nil || lock == nil {
				continue
			}
			active := lock.LockedUntil != nil && lock.LockedUntil.UTC().After(now)
			if !active && lock.FailedCount == 0 {
				continue
			}
			row := lockedAccountJSON{
				UserID:      u.ID,
				Email:       u.Email,
				FailedCount: lock.FailedCount,
				LockCount:   lock.LockCount,
			}
			if lock.LockedUntil != nil {
				s := lock.LockedUntil.UTC().Format(time.RFC3339)
				row.LockedUntil = &s
			}
			row.LockedReason = lock.LockedReason
			out = append(out, row)
		}
		return &lockoutStateOutput{Body: lockoutStateResponse{Locked: out}}, nil
	})
}
