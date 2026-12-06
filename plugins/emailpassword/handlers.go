package emailpassword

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
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/auth/passwordpolicy"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/events"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/telemetry"
	"github.com/yackey-labs/yauth/yautherr"
)

// epUserJSON is the shape of a User returned in API responses. It maps
// pointer fields to their JSON representation explicitly so the response
// is stable regardless of how domain.User evolves.
type epUserJSON struct {
	ID                 string  `json:"id"`
	Email              string  `json:"email"`
	DisplayName        *string `json:"display_name,omitempty"`
	EmailVerified      bool    `json:"email_verified"`
	Role               string  `json:"role"`
	MustChangePassword bool    `json:"must_change_password"`
}

func toEPUserJSON(u domain.User) epUserJSON {
	return epUserJSON{
		ID:                 u.ID,
		Email:              u.Email,
		DisplayName:        u.DisplayName,
		EmailVerified:      u.EmailVerified,
		Role:               u.Role,
		MustChangePassword: u.MustChangePassword,
	}
}

// reqFromCtx returns the *http.Request stashed by StashHTTPHuma. On an
// email-password route guarded by StashHTTPHuma it is always present; the nil
// guard maps an absent request to a 500 problem+json.
func reqFromCtx(ctx context.Context) (*http.Request, error) {
	r := middleware.HTTPRequestFromContext(ctx)
	if r == nil {
		return nil, huma.Error500InternalServerError("request unavailable")
	}
	return r, nil
}

// respFromCtx returns the http.ResponseWriter stashed by StashHTTPHuma, used by
// the routes that issue a Set-Cookie out-of-band (register, login,
// change-password). huma writes the status + body after the handler returns, so
// the cookie header lands first — the same pattern as magiclink's verify route.
func respFromCtx(ctx context.Context) (http.ResponseWriter, error) {
	w := middleware.HTTPResponseFromContext(ctx)
	if w == nil {
		return nil, huma.Error500InternalServerError("response unavailable")
	}
	return w, nil
}

// stashGuards is the per-operation middleware chain for PATCH /me: stash the
// raw request/writer, then require a valid identity. A must_change_password
// user is 403-gated here (they may not edit their profile until they rotate
// the provisioned credential). AuthUserFromContext recovers the resolved user
// inside the handler.
func stashGuards(api huma.API, mw *middleware.Middleware) huma.Middlewares {
	return huma.Middlewares{
		middleware.StashHTTPHuma(api),
		middleware.RequireAuthHuma(api, mw),
		// These routes edit the caller's own account. An org-scoped API key
		// resolves to the human who minted it, so without this a service
		// account could change that person's email — and from there take the
		// account over via password reset.
		middleware.RequireUserPrincipalHuma(api),
	}
}

// stashGuardsAllowMustChange is stashGuards for the two routes a must-change
// user MUST still reach: logout and change-password. The latter is what clears
// must_change_password; without this exemption the user could never escape the
// locked state.
func stashGuardsAllowMustChange(api huma.API, mw *middleware.Middleware) huma.Middlewares {
	return huma.Middlewares{
		middleware.StashHTTPHuma(api),
		middleware.RequireAuthHumaAllowMustChange(api, mw),
		// Personal-account routes: see stashGuards.
		middleware.RequireUserPrincipalHuma(api),
	}
}

// rateLimitedGuards is the per-operation middleware chain for the six public
// routes: the route's fixed-window rate limiter (outermost, writing its own
// problem+json 429 on block) followed by StashHTTPHuma so the handlers that need
// it can reach RequestIP and the cookie writer. The request body itself is a
// huma-native typed Body (parsed/validated by huma), not a stashed decode.
func rateLimitedGuards(rl func(http.Handler) http.Handler, api huma.API) huma.Middlewares {
	return huma.Middlewares{
		middleware.RateLimitHuma(rl),
		middleware.StashHTTPHuma(api),
	}
}

// The per-recipient mail budget. See plugin.AllowRecipient for why the per-IP
// limiter is not enough on the routes that put mail in somebody else's inbox.
//
// Deliberately conservative and deliberately NOT operator-configurable yet: a
// per-recipient bucket is itself a denial-of-recovery lever — an attacker who
// burns a victim's forgot-password budget locks them out of self-service reset
// for the window — so the window stays short and the allowance stays generous
// enough for a real person who mistypes their address twice and re-requests.
const (
	maxMailsPerRecipient    = 5
	mailsPerRecipientWindow = time.Hour
)

// resendVerificationOp names the per-recipient bucket for
// /resend-verification. It is NOT in plugin's RateLimitOp const block: that
// block's string values are yaml keys under rate_limit.*, and this route has no
// operator-configurable rule (its per-IP limiter is a fixed host.RateLimit).
// The value is only a bucket namespace.
const resendVerificationOp = plugin.RateLimitOp("resend_verification")

// accountExistsOp names the per-recipient bucket for the "account already
// exists" notice /register mails when the address is taken. Like
// resendVerificationOp it is a bucket namespace, not a yaml key.
const accountExistsOp = plugin.RateLimitOp("account_exists")

// sendAsync runs fn — a mail dispatch — off the request goroutine.
//
// Two reasons, and the second is why the timeout is not optional. First,
// response time: a route that blocks on an SMTP conversation for a known
// address and returns in a millisecond for an unknown one has handed back the
// account-existence answer whatever its body says. Second, the mail is not
// part of the transaction the caller is waiting on — the token is already
// durably persisted, and a mailer failure was already only ever logged.
//
// context.WithoutCancel keeps the trace and any request-scoped values while
// detaching the deadline, so the send is not cancelled the instant the
// response is written; the 30s cap then bounds how long a detached send may
// live. Without the cap this helper would convert "one request parked on a
// wedged relay" into "one goroutine per send, retained forever" — which is
// also why plugins/mailer/smtp had to grow a real dial timeout and honour
// cancellation before this could ship. A panic in fn (a custom Mailer) is
// logged rather than taking the process down: on the request goroutine it
// would have failed one request.
func (p *emailPasswordPlugin) sendAsync(ctx context.Context, fn func(context.Context)) {
	detached := context.WithoutCancel(ctx)
	go func() {
		sendCtx, cancel := context.WithTimeout(detached, 30*time.Second)
		defer cancel()
		defer func() {
			if v := recover(); v != nil {
				p.logger.ErrorContext(sendCtx, "email-password: mail dispatch panicked", "panic", v)
			}
		}()
		fn(sendCtx)
	}()
}

// cookieOptionsFromHost mirrors host config onto auth.CookieOptions.
// The request is forwarded so a CookieDomain of "auto" resolves to the
// inbound Host header at issuance time.
func cookieOptionsFromHost(host plugin.PluginHost, r *http.Request, maxAge int) auth.CookieOptions {
	sameSite := "Lax"
	switch host.CookieSameSite() {
	case http.SameSiteStrictMode:
		sameSite = "Strict"
	case http.SameSiteNoneMode:
		sameSite = "None"
	}
	return auth.CookieOptions{
		Name:     host.CookieName(),
		Path:     host.CookiePath(),
		Domain:   auth.ResolveCookieDomain(host.CookieDomain(), r),
		Secure:   host.CookieSecure(),
		SameSite: sameSite,
		MaxAge:   maxAge,
	}
}

// validEmail does the absolute minimum email validation: non-empty,
// contains an "@", and has at least one char on each side. Real email
// validation belongs in a dedicated library and is out of scope for the
// MVP.
func validEmail(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	at := strings.Index(s, "@")
	return at > 0 && at < len(s)-1
}

// --- /register ----------------------------------------------------------

// noticeAccountExists tells the owner of a taken address that someone tried
// to register it. The per-recipient budget is what stops /register being a
// mail cannon at that inbox: the per-IP register limiter keys on the sender,
// so N source addresses would otherwise deliver N notices. Over budget, the
// notice is dropped silently — the caller's neutral response must not change.
func (p *emailPasswordPlugin) noticeAccountExists(ctx context.Context, host plugin.PluginHost, email string) {
	if !plugin.AllowRecipient(ctx, host, accountExistsOp, email, maxMailsPerRecipient, mailsPerRecipientWindow) {
		return
	}
	p.sendAsync(ctx, func(ctx context.Context) {
		if err := p.cfg.Mailer.SendAccountExists(ctx, email); err != nil {
			p.logger.ErrorContext(ctx, "email-password: send account-exists notice failed", "email", redactEmail(email), "err", err)
		}
	})
}

type registerRequest struct {
	Email       string   `json:"email,omitempty"`
	Password    string   `json:"password,omitempty"`
	DisplayName *string  `json:"display_name,omitempty"`
	_           struct{} `json:"-" additionalProperties:"false"`
}

// registerInput is the huma-native request: a typed JSON body. huma parses +
// validates it and rejects unknown fields (additionalProperties:false → 422),
// so the spec auto-derives the request schema — no decodeJSON bridge. Every
// field is omitempty so an absent field falls through to the plugin's own
// validation (generic 400 / enumeration-safe handling) rather than huma's
// pre-handler 422-required check.
type registerInput struct {
	Body registerRequest
}

// registerResponse mirrors the Rust shape: the freshly-created user plus
// an optional human-readable message. SPAs can read `User` to skip the
// post-register login redirect; the session cookie has already been
// issued.
//
// It is a UNION of the two legacy /register bodies so a single huma operation
// can marshal either, byte-identically:
//
//   - success (201): {"user": {...}, "message": "Account created."}
//   - enumeration-safe pending (200): {"status": "...", "message": "..."}
//
// Fields are declared in their original key order with omitempty so the
// emitted JSON matches the legacy writeJSON output exactly for each branch.
// User is a pointer so the success branch carries `user` and the pending
// branch omits it.
type registerResponse struct {
	User    *epUserJSON `json:"user,omitempty"`
	Status  string      `json:"status,omitempty"`
	Message string      `json:"message,omitempty"`
}

// registerOutput carries the dynamic status: 200 for the enumeration-safe
// pending response, 201 for a fresh account. The Status field overrides the
// operation's DefaultStatus per-response, so every return path sets it.
type registerOutput struct {
	Status int
	Body   registerResponse
}

// pendingRegisterOutput builds the enumeration-safe 200 response returned when
// the supplied email already maps to an existing account (or a concurrent
// registration won the race). The shape mirrors a fresh-registration "check
// your inbox" UX without admitting that anything actually happened.
func pendingRegisterOutput() *registerOutput {
	return &registerOutput{
		Status: http.StatusOK,
		Body: registerResponse{
			Status:  "pending_verification",
			Message: "If the email is available, an account has been created. Check your inbox.",
		},
	}
}

// registerRegister wires POST {prefix}/register as a public, rate-limited
// huma-native operation. The request body is a huma-native typed Body; it
// REUSES the signups
// gate, password complexity / HIBP checks, enumeration-resistant duplicate
// handling, user+password+session creation, auto-join hook, and Set-Cookie;
// only the transport changes. Errors are RFC 9457 problem+json; success bodies
// stay byte-identical to the legacy writeJSON output.
func (p *emailPasswordPlugin) registerRegister(host plugin.PluginHost, api huma.API, prefix string, rl func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID:   "emailPasswordRegister",
		Method:        http.MethodPost,
		Path:          prefix + "/register",
		Summary:       "Create an account and start a session",
		Tags:          []string{"email-password"},
		Security:      []map[string][]string{}, // explicitly public
		DefaultStatus: http.StatusCreated,
		Middlewares:   rateLimitedGuards(rl, api),
	}, func(ctx context.Context, in *registerInput) (*registerOutput, error) {
		r, err := reqFromCtx(ctx)
		if err != nil {
			return nil, err
		}
		w, err := respFromCtx(ctx)
		if err != nil {
			return nil, err
		}

		if !host.AllowSignups() {
			return nil, huma.Error403Forbidden("public registration is disabled")
		}
		req := in.Body
		req.Email = strings.TrimSpace(strings.ToLower(req.Email))
		if !validEmail(req.Email) {
			return nil, huma.Error400BadRequest("email must contain '@'")
		}
		var policyErr error
		_ = telemetry.WithSpan(ctx, "yauth.password.policy", trace.SpanKindInternal, func(context.Context) error {
			policyErr = p.validatePasswordComplexity(req.Password)
			return policyErr
		})
		if policyErr != nil {
			return nil, huma.Error400BadRequest(policyErr.Error())
		}
		if pwned, msg := p.checkHIBP(ctx, req.Password); pwned {
			return nil, huma.Error422UnprocessableEntity(msg)
		}

		repo := host.Repo()

		// Email-enumeration resistance: when the email already has an
		// account, return the same shape as a successful "registration
		// pending verification" response and email the user out-of-band.
		// This matches the Rust reference implementation.
		var existing *domain.User
		lookupErr := telemetry.WithSpan(ctx, "yauth.user.lookup", trace.SpanKindInternal, func(ctx context.Context) error {
			u, e := repo.GetUserByEmail(ctx, req.Email)
			existing = u
			return e
		})
		if err := lookupErr; err == nil && existing != nil {
			p.noticeAccountExists(ctx, host, req.Email)
			// Burn the same Argon2id cost the create path pays below. Without
			// this the duplicate branch returns an order of magnitude faster
			// than a real registration, which hands the account-existence
			// answer straight back however neutral the response body is. The
			// sibling mitigation on /login is the same call.
			_ = auth.DummyVerify(req.Password)
			return pendingRegisterOutput(), nil
		} else if err != nil && !errors.Is(err, yautherr.ErrNotFound) {
			return nil, huma.Error500InternalServerError("unable to look up user")
		}

		role := "user"
		if host.AutoAdminFirstUser() {
			// Promote the first user to admin. Race window: two concurrent
			// first-registrations can both observe AnyUserExists=false and
			// both become admin. Documented as acceptable for MVP — operators
			// can downgrade extras manually via the admin plugin.
			any, err := repo.AnyUserExists(ctx)
			if err == nil && !any {
				role = "admin"
			}
		}

		now := time.Now().UTC()
		var displayName *string
		if req.DisplayName != nil {
			trimmed := strings.TrimSpace(*req.DisplayName)
			if trimmed != "" {
				displayName = &trimmed
			}
		}
		user, err := repo.CreateUser(ctx, domain.NewUser{
			ID:          uuid.NewString(),
			Email:       req.Email,
			Role:        role,
			DisplayName: displayName,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
		if err != nil {
			if errors.Is(err, yautherr.ErrUserExists) {
				// Race with a concurrent registration: same email got
				// inserted between our lookup and CreateUser. Preserve
				// enumeration resistance by responding success.
				p.noticeAccountExists(ctx, host, req.Email)
				_ = auth.DummyVerify(req.Password)
				return pendingRegisterOutput(), nil
			}
			return nil, huma.Error500InternalServerError("unable to create user")
		}
		// Attribute the registration to the freshly-created principal.
		telemetry.SetUserID(ctx, user.ID)

		hash, err := auth.HashPassword(req.Password)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to hash password")
		}
		if err := repo.UpsertPassword(ctx, domain.NewPassword{
			UserID:       user.ID,
			PasswordHash: hash,
		}); err != nil {
			return nil, huma.Error500InternalServerError("unable to store password")
		}

		// Issue a verification token and email the link. Failures are
		// logged but never bubble up — the account is usable, the user
		// can request a fresh link via /resend-verification.
		if err := p.issueVerificationEmail(ctx, repo, user.ID, user.Email); err != nil {
			p.logger.ErrorContext(ctx, "email-password: issue verification email failed", "user_id", user.ID, "err", err)
		}

		// JIT-membership auto-join (yauth #90 port). The hook is
		// idempotent and short-circuits to a no-op when no verified
		// OrganizationDomain matches the user's email domain. Errors
		// are logged but never bubble up — a transient repo failure
		// here shouldn't block the registration.
		if results, err := auth.AutoJoinFromEmail(ctx, repo, user.ID, user.Email, user.EmailVerified, now); err != nil {
			p.logger.ErrorContext(ctx, "email-password: auto-join from email failed", "user_id", user.ID, "err", err)
		} else {
			for _, res := range results {
				if res.AlreadyMember {
					continue
				}
				uid := user.ID
				orgID := res.OrganizationID
				role := res.Role
				_, _ = host.Emit(ctx, events.AuthEvent{
					Type:   "membership.auto_joined",
					UserID: &uid,
					Email:  &user.Email,
					Metadata: map[string]any{
						"organization_id": orgID,
						"role":            role,
						"membership_id":   res.MembershipID,
					},
				})
			}
		}

		// Informational: webhooks/audit listen, decisions ignored. Emitted
		// before the response branch so both modes fire it identically.
		uid := user.ID
		emailCopy := user.Email
		method := "email-password"
		_, _ = host.Emit(ctx, events.AuthEvent{
			Type:      events.EventUserRegistered,
			UserID:    &uid,
			Email:     &emailCopy,
			IPAddress: middleware.RequestIP(r),
			Method:    &method,
		})

		// Enumeration-neutral by default: the account was created, but saying
		// so — 201 vs 200, a user object vs none, a Set-Cookie vs none — is an
		// account-existence oracle on a public endpoint, and the duplicate
		// branch above only pretends to be neutral if this branch agrees with
		// it. So the successful registration answers with the SAME body the
		// duplicate does and issues no session; the client signs in at /login.
		// See Config.RevealRegistrationOutcome for the opt-out and its cost.
		if !p.cfg.RevealRegistrationOutcome {
			return pendingRegisterOutput(), nil
		}

		var raw string
		err = telemetry.WithSpan(ctx, "yauth.session.create", trace.SpanKindInternal, func(ctx context.Context) error {
			r2, _, serr := auth.IssueSession(ctx, repo, user.ID, middleware.RequestIP(r), requestUA(r), host.SessionTTL())
			raw = r2
			return serr
		})
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to issue session")
		}

		http.SetCookie(w, auth.SessionCookie(
			cookieOptionsFromHost(host, r, int(host.SessionTTL().Seconds())),
			raw,
		))
		uj := toEPUserJSON(user)
		return &registerOutput{
			Status: http.StatusCreated,
			Body: registerResponse{
				User:    &uj,
				Message: "Account created.",
			},
		}, nil
	})
}

// --- /login -------------------------------------------------------------

type loginRequest struct {
	Email      string   `json:"email,omitempty"`
	Password   string   `json:"password,omitempty"`
	RememberMe bool     `json:"remember_me,omitempty"`
	_          struct{} `json:"-" additionalProperties:"false"`
}

// loginInput is the huma-native request body for /login. huma parses +
// validates it (unknown fields → 422). Every field is omitempty so a missing
// email or password is NOT rejected pre-handler: it must fall through to the
// constant-time DummyVerify path that mitigates user enumeration via timing.
// /login still pairs with StashHTTPHuma (RequestIP / User-Agent / Set-Cookie).
type loginInput struct {
	Body loginRequest
}

// loginResponse is the union of the two legacy /login 200 bodies so a single
// huma operation marshals either, byte-identically:
//
//   - success: {"user": {...}}
//   - MFA step-up: {"require_mfa": true, "pending_session_id": "..."}
//
// Fields are in the original key order with omitempty: the success branch sets
// only User; the MFA branch sets only RequireMfa + PendingSessionID. The
// pending_session_id is opaque to this plugin; the MFA plugin owns its shape
// and consumption.
type loginResponse struct {
	User             *epUserJSON `json:"user,omitempty"`
	RequireMfa       bool        `json:"require_mfa,omitempty"`
	PendingSessionID string      `json:"pending_session_id,omitempty"`
}

// loginOutput wraps loginResponse; both branches return the default 200.
type loginOutput struct {
	Body loginResponse
}

// registerLogin wires POST {prefix}/login as a public, rate-limited huma-native
// operation. The request body is a huma-native typed Body; it REUSES the
// login-attempt /
// login-failed / login-succeeded event hooks (and their Block decisions), the
// timing/enumeration mitigation (DummyVerify on user-not-found and no-password,
// identical 401 detail), the ban/suspend/staged gates, the optional email-
// verification gate, MFA step-up, remember-me TTL, session issuance, and the
// Set-Cookie. The Block decisions return huma.NewError so a handler's own
// status is preserved (lockout refuses a locked account here with the same
// 401 an unknown address gets); all other errors are problem+json.
func (p *emailPasswordPlugin) registerLogin(host plugin.PluginHost, api huma.API, prefix string, rl func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordLogin",
		Method:      http.MethodPost,
		Path:        prefix + "/login",
		Summary:     "Verify a password and start a session",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{}, // explicitly public
		Middlewares: rateLimitedGuards(rl, api),
	}, func(ctx context.Context, in *loginInput) (*loginOutput, error) {
		r, err := reqFromCtx(ctx)
		if err != nil {
			return nil, err
		}
		w, err := respFromCtx(ctx)
		if err != nil {
			return nil, err
		}

		req := in.Body
		req.Email = strings.TrimSpace(strings.ToLower(req.Email))

		repo := host.Repo()
		ip := middleware.RequestIP(r)
		method := "email-password"

		// Pre-verification hook: rate-limit / IP block / etc.
		emailPtr := req.Email
		if dec, _ := host.Emit(ctx, events.AuthEvent{
			Type:      events.EventLoginAttempt,
			Email:     &emailPtr,
			IPAddress: ip,
			Method:    &method,
		}); dec.Kind == events.DecisionKindBlock {
			return nil, huma.NewError(decBlockStatus(dec), decBlockMessage(dec))
		}

		var user *domain.User
		err = telemetry.WithSpan(ctx, "yauth.user.lookup", trace.SpanKindInternal, func(ctx context.Context) error {
			u, lookupErr := repo.GetUserByEmail(ctx, req.Email)
			user = u
			return lookupErr
		})
		if err != nil {
			if errors.Is(err, yautherr.ErrNotFound) {
				// Constant-time dummy hash compare to mitigate user
				// enumeration via timing.
				_ = auth.DummyVerify(req.Password)
				p.emitLoginFailed(ctx, host, nil, &emailPtr, ip, "user-not-found")
				return nil, huma.Error401Unauthorized("invalid email or password")
			}
			return nil, huma.Error500InternalServerError("unable to look up user")
		}
		// Stamp the resolved principal onto the active span the MOMENT the
		// user is loaded — BEFORE password verification — so even a
		// failed-password attempt is attributable to a user.id. Works under
		// the consumer's otelhttp root span without yauth's HTTP middleware.
		telemetry.SetUserID(ctx, user.ID)

		pw, err := repo.GetPasswordByUserID(ctx, user.ID)
		if err != nil {
			if errors.Is(err, yautherr.ErrNotFound) {
				_ = auth.DummyVerify(req.Password)
				p.emitLoginFailed(ctx, host, &user.ID, &user.Email, ip, "no-password")
				return nil, huma.Error401Unauthorized("invalid email or password")
			}
			return nil, huma.Error500InternalServerError("unable to look up password")
		}
		// The Argon2id compare is the CPU cost we want visible in traces.
		var ok bool
		err = telemetry.WithSpan(ctx, "yauth.password.verify", trace.SpanKindInternal, func(context.Context) error {
			v, verr := auth.VerifyPassword(req.Password, pw.PasswordHash)
			ok = v
			return verr
		})
		if err != nil || !ok {
			// Honor Block decisions on bad-password (e.g., lockout).
			if dec, _ := host.Emit(ctx, events.AuthEvent{
				Type:      events.EventLoginFailed,
				UserID:    &user.ID,
				Email:     &user.Email,
				IPAddress: ip,
				Method:    &method,
				Reason:    strPtr("bad-password"),
			}); dec.Kind == events.DecisionKindBlock {
				return nil, huma.NewError(decBlockStatus(dec), decBlockMessage(dec))
			}
			return nil, huma.Error401Unauthorized("invalid email or password")
		}

		// Account-lifecycle gates. These used to run the moment the user was
		// loaded — BEFORE GetPasswordByUserID and VerifyPassword above — which
		// made /login an unauthenticated oracle: POSTing any address with a
		// deliberately WRONG password returned 403 "account suspended" /
		// "account is deactivated" / "account is not active yet" for a real
		// account in that state, while an unknown address returned 401. An
		// anonymous caller could therefore enumerate which colleagues had been
		// banned, offboarded or not yet started, over any address they cared to
		// guess. The three branches also returned before any Argon2id work, so
		// the response time repeated the answer even if the bodies had been
		// unified.
		//
		// The fix is ordering, not silence: these three distinct 403s are a
		// real part of the contract for a caller who has PROVEN they hold the
		// credential (clients render "your account was deactivated" from them),
		// so they are kept verbatim — same details, same order — and merely
		// moved behind the password check. They stay ahead of the
		// EventLoginSucceeded emit below so no observer (lockout clearing its
		// failure counter, audit, webhooks) ever sees a completed login for an
		// account that may not authenticate. p.emitLoginFailed stamps
		// events.AdministrativeRefusal(), which is what stops the lockout
		// plugin metering an administrative state as a credential failure.
		if user.Banned {
			p.emitLoginFailed(ctx, host, &user.ID, &user.Email, ip, "banned")
			return nil, huma.Error403Forbidden("account suspended")
		}
		if user.SuspendedAt != nil {
			p.emitLoginFailed(ctx, host, &user.ID, &user.Email, ip, "suspended")
			return nil, huma.Error403Forbidden("account is deactivated")
		}
		if user.Staged(time.Now().UTC()) {
			p.emitLoginFailed(ctx, host, &user.ID, &user.Email, ip, "staged")
			return nil, huma.Error403Forbidden("account is not active yet")
		}

		if (p.cfg.RequireEmailVerification || plugin.RequireEmailVerification(host)) && !user.EmailVerified {
			p.emitLoginFailed(ctx, host, &user.ID, &user.Email, ip, "email-unverified")
			return nil, huma.Error403Forbidden("verify your email before logging in")
		}

		// Password is correct. Give handlers a chance to interpose:
		// Block (account locked, etc.) or RequireMfa (TOTP step-up).
		dec, _ := host.Emit(ctx, events.AuthEvent{
			Type:      events.EventLoginSucceeded,
			UserID:    &user.ID,
			Email:     &user.Email,
			IPAddress: ip,
			Method:    &method,
		})
		switch dec.Kind {
		case events.DecisionKindBlock:
			return nil, huma.NewError(decBlockStatus(dec), decBlockMessage(dec))
		case events.DecisionKindRequireMfa:
			claimed, cerr := auth.ClaimedSince(ctx, repo, user)
			if cerr != nil {
				return nil, huma.Error500InternalServerError("unable to issue session")
			}
			if claimed {
				return nil, huma.Error401Unauthorized("invalid email or password")
			}
			return &loginOutput{Body: loginResponse{
				RequireMfa:       true,
				PendingSessionID: dec.PendingSessionID,
			}}, nil
		}

		ttl := host.SessionTTL()
		if req.RememberMe && p.cfg.RememberMeTTL > 0 {
			ttl = p.cfg.RememberMeTTL
		}

		var raw string
		err = telemetry.WithSpan(ctx, "yauth.session.create", trace.SpanKindInternal, func(ctx context.Context) error {
			r2, _, serr := auth.IssueSessionUnlessClaimed(ctx, repo, user, ip, requestUA(r), ttl)
			raw = r2
			return serr
		})
		if errors.Is(err, auth.ErrClaimedDuringSignIn) {
			return nil, huma.Error401Unauthorized("invalid email or password")
		}
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to issue session")
		}

		http.SetCookie(w, auth.SessionCookie(
			cookieOptionsFromHost(host, r, int(ttl.Seconds())),
			raw,
		))
		uj := toEPUserJSON(*user)
		return &loginOutput{Body: loginResponse{User: &uj}}, nil
	})
}

// emitLoginFailed fires a login.failed event without honoring the
// returned decision — used in branches where the response is already
// fixed (e.g., user-not-found returning 401 to avoid enumeration).
//
// Every caller is a refusal where NO CREDENTIAL WAS COMPARED: the address is
// unknown, or the account is banned / suspended / staged / has no password
// row / has an unverified email. Each of those events is therefore stamped
// with events.AdministrativeRefusal(), which tells lockout not to move its
// failure counter. Without the marker /login was a remote off switch for any
// named account: an SSO-provisioned user has no password to fail, yet five
// unauthenticated guesses locked them out of the federated and passkey logins
// they do have, and a suspended account was locked by its own suspension so
// that reinstating it gave nothing back. The observers that only RECORD a
// refusal — audit rows, webhooks — still receive the event unchanged.
//
// A genuine credential failure must NOT use this helper: the bad-password
// branch above emits its own login.failed inline, without the marker and
// honouring the Block decision, so real guessing still locks the account.
func (p *emailPasswordPlugin) emitLoginFailed(ctx context.Context, host plugin.PluginHost, userID, email, ip *string, reason string) {
	method := "email-password"
	r := reason
	_, _ = host.Emit(ctx, events.AuthEvent{
		Type:      events.EventLoginFailed,
		UserID:    userID,
		Email:     email,
		IPAddress: ip,
		Method:    &method,
		Reason:    &r,
		Metadata:  events.AdministrativeRefusal(),
	})
}

func strPtr(s string) *string { return &s }

func decBlockStatus(d events.Decision) int {
	if d.BlockStatus == 0 {
		return http.StatusForbidden
	}
	return d.BlockStatus
}

func decBlockMessage(d events.Decision) string {
	if d.BlockMessage == "" {
		return "request blocked"
	}
	return d.BlockMessage
}

// --- /logout ------------------------------------------------------------

// logoutOutput carries no body; the operation's DefaultStatus drives the 204.
type logoutOutput struct{}

// registerLogout wires POST {prefix}/logout as an authenticated huma-native
// operation (RequireAuthHuma). It REUSES the legacy session deletion by cookie
// token-hash, the informational logout event, and the cookie-clear; the
// Set-Cookie is written on the stashed writer and the 204 comes from
// DefaultStatus.
func (p *emailPasswordPlugin) registerLogout(host plugin.PluginHost, api huma.API, mw *middleware.Middleware, prefix string) {
	huma.Register(api, huma.Operation{
		OperationID:   "emailPasswordLogout",
		Method:        http.MethodPost,
		Path:          prefix + "/logout",
		Summary:       "Delete the current session and clear the cookie",
		Tags:          []string{"email-password"},
		Security:      []map[string][]string{{"sessionCookie": {}}},
		DefaultStatus: http.StatusNoContent,
		Middlewares:   stashGuardsAllowMustChange(api, mw),
	}, func(ctx context.Context, _ *struct{}) (*logoutOutput, error) {
		r, err := reqFromCtx(ctx)
		if err != nil {
			return nil, err
		}
		w, err := respFromCtx(ctx)
		if err != nil {
			return nil, err
		}

		// RequireAuth has placed an AuthUser in ctx. We could read the
		// session ID from there, but using the cookie is the simpler and
		// equally correct path: hash and delete by token hash.
		c, err := r.Cookie(host.CookieName())
		if err == nil && c.Value != "" {
			hash := auth.HashToken(c.Value)
			_, _ = host.Repo().DeleteSession(ctx, hash)
		}

		// Informational logout event. AuthUser is in context (RequireAuth
		// guarded this route); pull user/session ids from it when present.
		var userID, sessionID *string
		if au, ok := middleware.AuthUserFromContext(ctx); ok && au != nil {
			uid := au.User.ID
			sid := au.Session.ID
			userID = &uid
			sessionID = &sid
		}
		_, _ = host.Emit(ctx, events.AuthEvent{
			Type:      events.EventLogout,
			UserID:    userID,
			SessionID: sessionID,
			IPAddress: middleware.RequestIP(r),
		})

		http.SetCookie(w, auth.ClearSessionCookie(cookieOptionsFromHost(host, r, -1)))
		return &logoutOutput{}, nil
	})
}

// --- /session -----------------------------------------------------------

// sessionUserBody carries the per-user fields of the /session and
// /me responses. Wrapping it under `user` (see sessionResponse below)
// keeps the response forward-compatible — adding session metadata like
// expires_at doesn't move user fields around.
type sessionUserBody struct {
	ID            string  `json:"id"`
	Email         string  `json:"email"`
	DisplayName   *string `json:"display_name,omitempty"`
	EmailVerified bool    `json:"email_verified"`
	Role          string  `json:"role"`
	Banned        bool    `json:"banned"`
	// MustChangePassword surfaces the forced-password-change flag so a SPA
	// can redirect the user to a change-password screen after login. yauth
	// does not block authentication on this flag; enforcement is app-side.
	MustChangePassword bool     `json:"must_change_password"`
	AuthMethod         string   `json:"auth_method"`
	Scopes             []string `json:"scopes"`
}

// sessionResponse wraps the user under `user`. Future session fields
// (expires_at, last_seen_at) belong at the top level alongside `user`.
type sessionResponse struct {
	User      sessionUserBody `json:"user"`
	ExpiresAt *time.Time      `json:"expires_at,omitempty"`
}

func toSessionUserBody(au *domain.AuthUser) sessionUserBody {
	method := au.Method
	if method == "" {
		method = domain.AuthMethodCookie
	}
	return sessionUserBody{
		ID:                 au.User.ID,
		Email:              au.User.Email,
		DisplayName:        au.User.DisplayName,
		EmailVerified:      au.User.EmailVerified,
		Role:               au.User.Role,
		Banned:             au.User.Banned,
		MustChangePassword: au.User.MustChangePassword,
		AuthMethod:         method,
		Scopes:             []string{},
	}
}

func toSessionResponse(au *domain.AuthUser) sessionResponse {
	return sessionResponse{User: toSessionUserBody(au)}
}

// sessionOutput wraps sessionResponse; returns the default 200.
type sessionOutput struct {
	Body sessionResponse
}

// registerSession wires GET {prefix}/session as an authenticated huma-native
// operation. RequireAuthHuma resolves the identity and injects it; the handler
// reads it from ctx (no body, cookie, or IP, so no StashHTTPHuma is needed) and
// projects the same sessionResponse the legacy handler produced.
func (p *emailPasswordPlugin) registerSession(host plugin.PluginHost, api huma.API, mw *middleware.Middleware, prefix string) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordSession",
		Method:      http.MethodGet,
		Path:        prefix + "/session",
		Summary:     "Return the current authenticated user",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{{"sessionCookie": {}}},
		Middlewares: huma.Middlewares{middleware.RequireAuthHumaAllowMustChange(api, mw)},
	}, func(ctx context.Context, _ *struct{}) (*sessionOutput, error) {
		au, ok := middleware.AuthUserFromContext(ctx)
		if !ok || au == nil {
			return nil, huma.Error401Unauthorized("not authenticated")
		}
		return &sessionOutput{Body: toSessionResponse(au)}, nil
	})
}

// --- /change-password ---------------------------------------------------

type changePasswordRequest struct {
	CurrentPassword string   `json:"current_password,omitempty"`
	NewPassword     string   `json:"new_password,omitempty"`
	_               struct{} `json:"-" additionalProperties:"false"`
}

// changePasswordInput is the huma-native request body. huma parses + validates
// it (unknown fields → 422); both fields are omitempty so absence falls
// through to business logic (complexity 400 / current-password 401) rather
// than a pre-handler 422. The route keeps StashHTTPHuma for RequestIP and the
// re-issued session cookie.
type changePasswordInput struct {
	Body changePasswordRequest
}

type changePasswordResponse struct {
	Message string `json:"message"`
}

// changePasswordOutput wraps changePasswordResponse; returns the default 200.
type changePasswordOutput struct {
	Body changePasswordResponse
}

// registerChangePassword wires POST {prefix}/change-password as an
// authenticated huma-native operation (RequireAuthHuma). The request body is a
// huma-native typed Body; it REUSES the
// current-password verification, reuse / history / HIBP
// checks, password rotation, full session revocation + re-issue for the caller,
// and the password-changed event; the new session cookie is written on the
// stashed writer.
//
// Verifying the current password makes this route a password oracle for
// anyone holding a session, so a guess here costs what a guess at /login
// costs: loginRL is /login's own limiter (one per-IP bucket for every route
// that checks the password), and the check runs through the same
// login.attempt / login.failed events, so lockout counts each miss and
// refuses a locked account before the compare.
func (p *emailPasswordPlugin) registerChangePassword(host plugin.PluginHost, api huma.API, mw *middleware.Middleware, prefix string, loginRL func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordChangePassword",
		Method:      http.MethodPost,
		Path:        prefix + "/change-password",
		Summary:     "Rotate the current user's password",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{{"sessionCookie": {}}},
		Middlewares: append(huma.Middlewares{middleware.RateLimitHuma(loginRL)}, stashGuardsAllowMustChange(api, mw)...),
	}, func(ctx context.Context, in *changePasswordInput) (*changePasswordOutput, error) {
		r, err := reqFromCtx(ctx)
		if err != nil {
			return nil, err
		}
		w, err := respFromCtx(ctx)
		if err != nil {
			return nil, err
		}

		au, ok := middleware.AuthUserFromContext(ctx)
		if !ok || au == nil {
			return nil, huma.Error401Unauthorized("not authenticated")
		}

		// The change-password route is RequireAuth-gated, so ResolveAuth has
		// already stamped user.id on the active span. Re-stamp defensively in
		// case a future caller reaches here via a different path.
		telemetry.SetUserID(ctx, au.User.ID)

		req := in.Body
		var policyErr error
		_ = telemetry.WithSpan(ctx, "yauth.password.policy", trace.SpanKindInternal, func(context.Context) error {
			policyErr = p.validatePasswordComplexity(req.NewPassword)
			return policyErr
		})
		if policyErr != nil {
			return nil, huma.Error400BadRequest(policyErr.Error())
		}

		repoRef := host.Repo()
		ip := middleware.RequestIP(r)
		method := "email-password"
		userID := au.User.ID

		if dec, _ := host.Emit(ctx, events.AuthEvent{
			Type:      events.EventLoginAttempt,
			UserID:    &userID,
			Email:     &au.User.Email,
			IPAddress: ip,
			Method:    &method,
		}); dec.Kind == events.DecisionKindBlock {
			return nil, huma.NewError(decBlockStatus(dec), decBlockMessage(dec))
		}

		pw, err := repoRef.GetPasswordByUserID(ctx, au.User.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to load current password")
		}
		var ok2 bool
		err = telemetry.WithSpan(ctx, "yauth.password.verify", trace.SpanKindInternal, func(context.Context) error {
			v, verr := auth.VerifyPassword(req.CurrentPassword, pw.PasswordHash)
			ok2 = v
			return verr
		})
		if err != nil || !ok2 {
			if dec, _ := host.Emit(ctx, events.AuthEvent{
				Type:      events.EventLoginFailed,
				UserID:    &userID,
				Email:     &au.User.Email,
				IPAddress: ip,
				Method:    &method,
				Reason:    strPtr("bad-current-password"),
			}); dec.Kind == events.DecisionKindBlock {
				return nil, huma.NewError(decBlockStatus(dec), decBlockMessage(dec))
			}
			return nil, huma.Error401Unauthorized("current password is incorrect")
		}

		// Reject reuse of the current password.
		if same, _ := auth.VerifyPassword(req.NewPassword, pw.PasswordHash); same {
			return nil, huma.Error400BadRequest("new password must differ from current password")
		}

		if err := p.checkHistory(ctx, repoRef, au.User.ID, req.NewPassword); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}

		if pwned, msg := p.checkHIBP(ctx, req.NewPassword); pwned {
			return nil, huma.Error422UnprocessableEntity(msg)
		}

		newHash, err := auth.HashPassword(req.NewPassword)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to hash password")
		}

		// Append the previous hash to history before overwriting.
		p.recordHistory(ctx, repoRef, au.User.ID, pw.PasswordHash)

		if err := repoRef.UpsertPassword(ctx, domain.NewPassword{
			UserID:       au.User.ID,
			PasswordHash: newHash,
		}); err != nil {
			return nil, huma.Error500InternalServerError("unable to store password")
		}

		// Clear the forced-password-change flag, if set: the user has now
		// rotated the out-of-band credential. The password is already
		// durably stored, so a setter failure must not fail the change —
		// log and continue (mirrors the reset-password idiom below).
		if err := repoRef.SetUserMustChangePassword(ctx, au.User.ID, false); err != nil && !errors.Is(err, yautherr.ErrNotFound) {
			p.logger.ErrorContext(ctx, "email-password: clear must_change_password after change failed", "user_id", au.User.ID, "err", err)
		}

		// Invalidate every other session for this user, then re-issue a
		// fresh session for the caller and update the cookie. This keeps
		// the user logged in on the request that just rotated their
		// password while logging them out everywhere else.
		if _, err := repoRef.DeleteUserSessions(ctx, au.User.ID); err != nil {
			return nil, huma.Error500InternalServerError("unable to revoke sessions")
		}
		// Cookie sessions are only half of the credential surface: a bearer
		// client holds a refresh token that outlives them (30 days by
		// default) and rolls forward indefinitely. Rotating the password is
		// THE control a user reaches for after a compromise, so it has to
		// terminate those too — the same pairing admin-suspend, SCIM
		// deprovision and back-channel logout already do. The session issued
		// below is minted after this call, so the caller keeps the device
		// they just rotated on; only pre-rotation refresh tokens die.
		if _, err := repoRef.RevokeAllUserRefreshTokens(ctx, au.User.ID); err != nil {
			return nil, huma.Error500InternalServerError("unable to revoke refresh tokens")
		}
		// Sessions and refresh tokens are still not the whole credential
		// surface. An outstanding password-reset link, magic link or unlock
		// token each authenticates on its own, in an inbox the attacker may be
		// the reason the user is here. See invalidateRecoveryTokens.
		p.invalidateRecoveryTokens(ctx, repoRef, au.User.ID, au.User.Email)
		raw, _, err := auth.IssueSessionUnlessClaimed(ctx, repoRef, &au.User, middleware.RequestIP(r), requestUA(r), host.SessionTTL())
		if errors.Is(err, auth.ErrClaimedDuringSignIn) {
			p.withdrawPassword(ctx, repoRef, au.User.ID, newHash)
			return nil, huma.Error401Unauthorized("current password is incorrect")
		}
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to re-issue session")
		}
		http.SetCookie(w, auth.SessionCookie(
			cookieOptionsFromHost(host, r, int(host.SessionTTL().Seconds())),
			raw,
		))

		uid := au.User.ID
		em := au.User.Email
		_, _ = host.Emit(ctx, events.AuthEvent{
			Type:      events.EventPasswordChanged,
			UserID:    &uid,
			Email:     &em,
			IPAddress: middleware.RequestIP(r),
		})

		return &changePasswordOutput{Body: changePasswordResponse{Message: "Password changed."}}, nil
	})
}

// withdrawPassword removes the password a change stored when a takeover claim
// ran while the change was checking the current one: the claim removed the
// registrant's password, and the change must not put one back. A password the
// mailbox owner has set since is left alone.
func (p *emailPasswordPlugin) withdrawPassword(ctx context.Context, r interface {
	GetPasswordByUserID(ctx context.Context, userID string) (*domain.Password, error)
	DeletePassword(ctx context.Context, userID string) error
}, userID, storedHash string) {
	current, err := r.GetPasswordByUserID(ctx, userID)
	if err != nil || current.PasswordHash != storedHash {
		return
	}
	if err := r.DeletePassword(ctx, userID); err != nil {
		p.logger.ErrorContext(ctx, "email-password: withdraw password changed during a takeover claim failed", "user_id", userID, "err", err)
	}
}

// --- PATCH /me ---------------------------------------------------------

type patchMeRequest struct {
	DisplayName *string  `json:"display_name,omitempty"`
	_           struct{} `json:"-" additionalProperties:"false"`
}

// patchMeInput is the huma-native request body. A value (non-pointer) Body
// with an omitempty pointer field preserves the legacy semantics: an empty
// body `{}` is a 200 no-op, an unknown field is a 422, and a present
// display_name (including empty string → clear) updates the profile.
type patchMeInput struct {
	Body patchMeRequest
}

// patchMeOutput wraps sessionResponse; returns the default 200.
type patchMeOutput struct {
	Body sessionResponse
}

// registerPatchMe wires PATCH {prefix}/me as an authenticated huma-native
// operation (RequireAuthHuma). The request body is a huma-native typed Body;
// it REUSES the
// display-name update (trim-to-nil clears it), and re-projects the updated user
// through the same sessionResponse shape.
func (p *emailPasswordPlugin) registerPatchMe(host plugin.PluginHost, api huma.API, mw *middleware.Middleware, prefix string) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordPatchMe",
		Method:      http.MethodPatch,
		Path:        prefix + "/me",
		Summary:     "Update the current user's profile",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{{"sessionCookie": {}}},
		Middlewares: stashGuards(api, mw),
	}, func(ctx context.Context, in *patchMeInput) (*patchMeOutput, error) {
		au, ok := middleware.AuthUserFromContext(ctx)
		if !ok || au == nil {
			return nil, huma.Error401Unauthorized("not authenticated")
		}

		req := in.Body

		changes := domain.UpdateUser{}
		if req.DisplayName != nil {
			trimmed := strings.TrimSpace(*req.DisplayName)
			var newName *string
			if trimmed != "" {
				newName = &trimmed
			}
			changes.DisplayName = &newName
		}
		now := time.Now().UTC()
		changes.UpdatedAt = &now

		updated, err := host.Repo().UpdateUser(ctx, au.User.ID, changes)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to update user")
		}
		newAu := *au
		newAu.User = updated
		return &patchMeOutput{Body: toSessionResponse(&newAu)}, nil
	})
}

// --- helpers ------------------------------------------------------------

func requestUA(r *http.Request) *string {
	ua := r.UserAgent()
	if ua == "" {
		return nil
	}
	return &ua
}

// --- /verify-email ------------------------------------------------------

type verifyEmailRequest struct {
	Token string   `json:"token,omitempty"`
	_     struct{} `json:"-" additionalProperties:"false"`
}

// verifyEmailInput is the huma-native request body. Token is omitempty so an
// absent token falls through to the generic "token is required" 400 rather
// than a pre-handler 422; unknown fields are rejected (422). The route keeps
// StashHTTPHuma for RequestIP on the email-verified event.
type verifyEmailInput struct {
	Body verifyEmailRequest
}

type verifyEmailResponse struct {
	Message string `json:"message"`
}

// verifyEmailOutput wraps verifyEmailResponse; returns the default 200.
type verifyEmailOutput struct {
	Body verifyEmailResponse
}

// registerVerifyEmail wires POST {prefix}/verify-email as a public,
// rate-limited huma-native operation. The request body is a huma-native typed
// Body; it REUSES
// token consumption, the email-verified flag update, the email-verified event,
// and the JIT auto-join second chance; only the transport changes.
func (p *emailPasswordPlugin) registerVerifyEmail(host plugin.PluginHost, api huma.API, prefix string, rl func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordVerifyEmail",
		Method:      http.MethodPost,
		Path:        prefix + "/verify-email",
		Summary:     "Consume an email-verification token",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{}, // explicitly public
		Middlewares: rateLimitedGuards(rl, api),
	}, func(ctx context.Context, in *verifyEmailInput) (*verifyEmailOutput, error) {
		r, err := reqFromCtx(ctx)
		if err != nil {
			return nil, err
		}

		req := in.Body
		raw := strings.TrimSpace(req.Token)
		if raw == "" {
			return nil, huma.Error400BadRequest("token is required")
		}

		repoRef := host.Repo()
		hash := hashTokenSHA256(raw)

		ev, err := repoRef.ConsumeEmailVerification(ctx, hash)
		if err != nil || ev == nil {
			return nil, huma.Error401Unauthorized("token is invalid, expired, or already used")
		}
		// Attribute the verification to the principal once the token resolves.
		telemetry.SetUserID(ctx, ev.UserID)

		now := time.Now().UTC()
		u, err := repoRef.GetUserByID(ctx, ev.UserID)
		if err != nil || u == nil {
			return nil, huma.Error500InternalServerError("unable to mark email verified")
		}
		// Passkeys, links and API keys attached before this click may belong to
		// whoever registered the address rather than its owner.
		if _, err := auth.ClaimUnverifiedAccount(ctx, repoRef, u, auth.InboxProofConfirmation); err != nil {
			return nil, huma.Error500InternalServerError("unable to mark email verified")
		}

		uid := ev.UserID
		_, _ = host.Emit(ctx, events.AuthEvent{
			Type:      events.EventEmailVerified,
			UserID:    &uid,
			IPAddress: middleware.RequestIP(r),
		})

		// JIT-membership auto-join (yauth #90). The verify-email
		// hook is the second chance for any verified
		// OrganizationDomain row whose RequireEmailVerified gate
		// caused signup-time auto-join to skip the user. A failure is
		// logged and skipped — the verification succeeded and the user
		// shouldn't be penalized by a transient repo failure.
		if results, err := auth.AutoJoinFromEmail(ctx, repoRef, u.ID, u.Email, true, now); err != nil {
			p.logger.ErrorContext(ctx, "email-password: auto-join after email-verify failed", "user_id", u.ID, "err", err)
		} else {
			for _, res := range results {
				if res.AlreadyMember {
					continue
				}
				uidCopy := u.ID
				orgID := res.OrganizationID
				role := res.Role
				_, _ = host.Emit(ctx, events.AuthEvent{
					Type:   "membership.auto_joined",
					UserID: &uidCopy,
					Email:  &u.Email,
					Metadata: map[string]any{
						"organization_id": orgID,
						"role":            role,
						"membership_id":   res.MembershipID,
					},
				})
			}
		}

		return &verifyEmailOutput{Body: verifyEmailResponse{Message: "Email verified."}}, nil
	})
}

// --- /resend-verification -----------------------------------------------

type resendVerificationRequest struct {
	Email string   `json:"email,omitempty"`
	_     struct{} `json:"-" additionalProperties:"false"`
}

// resendVerificationInput is the huma-native request body. Email is omitempty
// so a missing email reaches the validEmail check (generic 400) instead of a
// pre-handler 422; unknown fields are rejected (422). Enumeration-safety is
// unchanged: every account-state path still returns the same generic 200.
type resendVerificationInput struct {
	Body resendVerificationRequest
}

type resendVerificationResponse struct {
	Message string `json:"message"`
}

const resendVerificationMessage = "If the email exists, a verification link has been sent."

// resendVerificationOutput wraps resendVerificationResponse; returns 200.
type resendVerificationOutput struct {
	Body resendVerificationResponse
}

// registerResendVerification wires POST {prefix}/resend-verification as a
// public, rate-limited huma-native operation. It REUSES the legacy strict body
// decode and the enumeration-safe semantics: every success path returns the
// same generic 200 body whether or not the account exists or is already
// verified; only a malformed body or invalid email yields a 4xx.
func (p *emailPasswordPlugin) registerResendVerification(host plugin.PluginHost, api huma.API, prefix string, rl func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordResendVerification",
		Method:      http.MethodPost,
		Path:        prefix + "/resend-verification",
		Summary:     "Email a fresh verification link",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{}, // explicitly public
		Middlewares: rateLimitedGuards(rl, api),
	}, func(ctx context.Context, in *resendVerificationInput) (*resendVerificationOutput, error) {
		req := in.Body
		req.Email = strings.TrimSpace(strings.ToLower(req.Email))
		if !validEmail(req.Email) {
			return nil, huma.Error400BadRequest("email must contain '@'")
		}

		repoRef := host.Repo()
		ok := &resendVerificationOutput{Body: resendVerificationResponse{Message: resendVerificationMessage}}

		// Always 200 to prevent enumeration. Quietly skip when the
		// account is missing or already verified.
		user, err := repoRef.GetUserByEmail(ctx, req.Email)
		if err != nil || user == nil {
			return ok, nil
		}
		if user.EmailVerified {
			return ok, nil
		}
		// Per-RECIPIENT budget on top of the per-IP one. Same amplifier as
		// /forgot-password: the address that receives the mail is not in the
		// middleware's key, so N source IPs deliver N mails to one inbox. Its
		// OWN bucket — sharing with forgot-password would let an attacker burn
		// one and deny the other. Refusal is the same neutral 200; this route
		// additionally distinguishes verified from unverified above, so a
		// distinguishable throttle would be doubly telling.
		if !plugin.AllowRecipient(ctx, host, resendVerificationOp, req.Email, maxMailsPerRecipient, mailsPerRecipientWindow) {
			return ok, nil
		}
		// Off the request goroutine, for the response-time reason documented
		// on /forgot-password's send. issueVerificationEmail persists the
		// token as well as mailing it, so the whole call moves — a token
		// written for a mail that never goes out is worse than neither.
		userID, recipient := user.ID, user.Email
		p.sendAsync(ctx, func(ctx context.Context) {
			if err := p.issueVerificationEmail(ctx, repoRef, userID, recipient); err != nil {
				p.logger.ErrorContext(ctx, "email-password: issue verification email failed", "user_id", userID, "err", err)
			}
		})
		return ok, nil
	})
}

// --- /forgot-password ---------------------------------------------------

type forgotPasswordRequest struct {
	Email string   `json:"email,omitempty"`
	_     struct{} `json:"-" additionalProperties:"false"`
}

// forgotPasswordInput is the huma-native request body. Email is omitempty so a
// missing email reaches the validEmail check (generic 400) instead of a
// pre-handler 422; unknown fields are rejected (422). Enumeration-safety is
// unchanged: every account-state path still returns the same generic 200.
type forgotPasswordInput struct {
	Body forgotPasswordRequest
}

type forgotPasswordResponse struct {
	Message string `json:"message"`
}

const forgotPasswordMessage = "If the email exists, a password-reset link has been sent."

// forgotPasswordOutput wraps forgotPasswordResponse; returns 200.
type forgotPasswordOutput struct {
	Body forgotPasswordResponse
}

// registerForgotPassword wires POST {prefix}/forgot-password as a public,
// rate-limited huma-native operation. The request body is a huma-native typed
// Body; it REUSES
// reset-token issuance, and mailer dispatch — and the enumeration-safe
// semantics: every success path (unknown email, token-gen failure, persistence
// failure, mail failure) returns the same generic 200 body; only a malformed
// body or invalid email yields a 4xx.
func (p *emailPasswordPlugin) registerForgotPassword(host plugin.PluginHost, api huma.API, prefix string, rl func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordForgotPassword",
		Method:      http.MethodPost,
		Path:        prefix + "/forgot-password",
		Summary:     "Email a password-reset link",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{}, // explicitly public
		Middlewares: rateLimitedGuards(rl, api),
	}, func(ctx context.Context, in *forgotPasswordInput) (*forgotPasswordOutput, error) {
		req := in.Body
		req.Email = strings.TrimSpace(strings.ToLower(req.Email))
		if !validEmail(req.Email) {
			return nil, huma.Error400BadRequest("email must contain '@'")
		}

		repoRef := host.Repo()
		ok := &forgotPasswordOutput{Body: forgotPasswordResponse{Message: forgotPasswordMessage}}

		user, err := repoRef.GetUserByEmail(ctx, req.Email)
		if err != nil || user == nil {
			return ok, nil
		}

		// Meter the RECIPIENT, not just the caller. See plugin.AllowRecipient:
		// the per-IP limiter budgets the sender, so one inbox absorbs the sum
		// of every source address's allowance.
		//
		// ORDERING IS LOAD-BEARING. This must sit BEFORE the retire-prior-links
		// call below. Putting it after would still let each flooded request
		// kill the reset link the victim is trying to click — half the exploit
		// survives a throttle that only stops the mail.
		//
		// A refusal returns the SAME neutral 200, never a 429: a
		// distinguishable refusal is the account-existence answer this body
		// exists to withhold, and the caller has already got past the address
		// lookup by this point.
		if !plugin.AllowRecipient(ctx, host, plugin.RateLimitForgotPassword, req.Email, maxMailsPerRecipient, mailsPerRecipientWindow) {
			return ok, nil
		}

		// Retire any earlier unused reset link before minting this one, so at
		// most ONE live reset token exists per account at a time. Previously
		// every call added a token and invalidated none, so an attacker who had
		// captured a link once kept a working one no matter how many times the
		// real user requested a fresh one — and each request grew the set of
		// links that had to stay out of the wrong hands. The user's most recent
		// request is the one they are looking at in their inbox.
		if _, err := repoRef.DeleteUnusedPasswordResetsForUser(ctx, user.ID); err != nil {
			p.logger.ErrorContext(ctx, "email-password: retire prior password resets failed", "user_id", user.ID, "err", err)
		}

		raw, hash, err := generateRawToken()
		if err != nil {
			return ok, nil
		}
		now := time.Now().UTC()
		if err := repoRef.CreatePasswordReset(ctx, domain.NewPasswordReset{
			ID:        uuid.NewString(),
			UserID:    user.ID,
			TokenHash: hash,
			ExpiresAt: now.Add(p.cfg.PasswordResetTokenTTL),
			CreatedAt: now,
		}); err != nil {
			return ok, nil
		}
		link := buildLink(p.cfg.PasswordResetLinkBaseURL, raw)
		// OFF the request goroutine. The bodies for a known and an unknown
		// address are byte-identical, but an unknown address returns above
		// without touching the mailer while a known one used to block on the
		// whole SMTP conversation — two orders of magnitude, which IS the
		// account-existence answer the neutral body exists to withhold. The
		// duplicate-address branch of /register has backgrounded its send for
		// exactly this reason since it was written; this call site did not
		// follow. A mailer failure is consequently no longer visible in the
		// response — the ErrorContext below is the only remaining signal.
		recipient, userID := user.Email, user.ID
		p.sendAsync(ctx, func(ctx context.Context) {
			if err := p.cfg.Mailer.SendPasswordReset(ctx, recipient, link); err != nil {
				p.logger.ErrorContext(ctx, "email-password: send password-reset email failed", "user_id", userID, "err", err)
			}
		})
		return ok, nil
	})
}

// --- /reset-password ----------------------------------------------------

type resetPasswordRequest struct {
	Token    string   `json:"token,omitempty"`
	Password string   `json:"password,omitempty"`
	_        struct{} `json:"-" additionalProperties:"false"`
}

// resetPasswordInput is the huma-native request body. Both fields are omitempty
// so an absent token reaches the "token is required" 400 and an absent
// password reaches the complexity 400 — neither becomes a pre-handler 422.
// Unknown fields are rejected (422). The route keeps StashHTTPHuma for
// RequestIP on the password-reset event.
type resetPasswordInput struct {
	Body resetPasswordRequest
}

type resetPasswordResponse struct {
	Message string `json:"message"`
}

// resetPasswordOutput wraps resetPasswordResponse; returns the default 200.
type resetPasswordOutput struct {
	Body resetPasswordResponse
}

// registerResetPassword wires POST {prefix}/reset-password as a public,
// rate-limited huma-native operation. The request body is a huma-native typed
// Body; it REUSES
// token consumption, reuse / history / HIBP checks, password rotation, full
// session revocation (the caller is unauthenticated, so no session survives),
// and the password-reset event; only the transport changes.
func (p *emailPasswordPlugin) registerResetPassword(host plugin.PluginHost, api huma.API, prefix string, rl func(http.Handler) http.Handler) {
	huma.Register(api, huma.Operation{
		OperationID: "emailPasswordResetPassword",
		Method:      http.MethodPost,
		Path:        prefix + "/reset-password",
		Summary:     "Consume a reset token and set a new password",
		Tags:        []string{"email-password"},
		Security:    []map[string][]string{}, // explicitly public
		Middlewares: rateLimitedGuards(rl, api),
	}, func(ctx context.Context, in *resetPasswordInput) (*resetPasswordOutput, error) {
		r, err := reqFromCtx(ctx)
		if err != nil {
			return nil, err
		}

		req := in.Body
		raw := strings.TrimSpace(req.Token)
		if raw == "" {
			return nil, huma.Error400BadRequest("token is required")
		}
		var policyErr error
		_ = telemetry.WithSpan(ctx, "yauth.password.policy", trace.SpanKindInternal, func(context.Context) error {
			policyErr = p.validatePasswordComplexity(req.Password)
			return policyErr
		})
		if policyErr != nil {
			return nil, huma.Error400BadRequest(policyErr.Error())
		}

		repoRef := host.Repo()
		hash := hashTokenSHA256(raw)

		pr, err := repoRef.ConsumePasswordReset(ctx, hash)
		if err != nil || pr == nil {
			return nil, huma.Error401Unauthorized("token is invalid, expired, or already used")
		}
		// Attribute the reset to the principal once the token resolves a user.
		telemetry.SetUserID(ctx, pr.UserID)

		// Re-check the account lifecycle. registerLogin does this on every
		// leg, and #111 pushed the same re-check through the bearer and
		// refresh legs; /reset-password consulted no lifecycle field at all,
		// so the kill switch was not a kill switch. An admin hits
		// /admin/users/{id}/suspend — or SCIM sends active:false, which sets
		// suspended_at globally — and anyone holding a link minted BEFORE that
		// moment could still write a new credential onto the offboarded
		// account, clear must_change_password, and wipe every session and
		// refresh token the org still had on it. The password that landed was
		// chosen by whoever held the link, and it goes live the moment the
		// suspension is ever lifted.
		//
		// The lookup is LOAD-BEARING and therefore fails CLOSED: a repo error
		// here must not become "no lifecycle state found, carry on". That is
		// the opposite of the treatment the (purely cosmetic) email lookup
		// further down used to get — and which this same `u` now replaces.
		//
		// Only banned and suspended. Deliberately NOT Staged, and deliberately
		// not user.CanAuthenticate(): a staged/invited account with a start
		// date in the future sets its FIRST password from the reset link in
		// its invite mail, which is a real provisioning flow. The gate has to
		// name the two states it means.
		//
		// The messages are verbatim the two registerLogin uses. Keeping them
		// distinct is not an enumeration leak here for the same reason it is
		// not there: the caller has already proven they hold a single-use
		// token bound to this account. No events are emitted — registerLogin's
		// emits exist to feed lockout's failure counter, and metering reset
		// attempts as login failures would be a new behaviour, not a fix.
		u, err := repoRef.GetUserByID(ctx, pr.UserID)
		if err != nil || u == nil {
			return nil, huma.Error500InternalServerError("unable to load account")
		}
		if u.Banned {
			return nil, huma.Error403Forbidden("account suspended")
		}
		if u.SuspendedAt != nil {
			return nil, huma.Error403Forbidden("account is deactivated")
		}
		// The reset link proved the mailbox. On an account whose address was
		// never proved, everything attached before now may be the registrant's
		// rather than the owner's, their password and its history included, so
		// the claim runs before the new password is compared with either.
		if _, err := auth.ClaimUnverifiedAccount(ctx, repoRef, u, auth.InboxProofTakeover); err != nil {
			return nil, huma.Error500InternalServerError("unable to reset password")
		}

		// Load current hash (if any) so we can compare and append to
		// history. Missing password is OK — the user may have signed
		// up via magic-link and is now setting a password.
		var currentHash string
		if cur, err := repoRef.GetPasswordByUserID(ctx, pr.UserID); err == nil && cur != nil {
			currentHash = cur.PasswordHash
		}
		if currentHash != "" {
			if same, _ := auth.VerifyPassword(req.Password, currentHash); same {
				return nil, huma.Error400BadRequest("new password must differ from current password")
			}
		}
		if err := p.checkHistory(ctx, repoRef, pr.UserID, req.Password); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if pwned, msg := p.checkHIBP(ctx, req.Password); pwned {
			return nil, huma.Error422UnprocessableEntity(msg)
		}

		newHash, err := auth.HashPassword(req.Password)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to hash password")
		}
		if currentHash != "" {
			p.recordHistory(ctx, repoRef, pr.UserID, currentHash)
		}
		if err := repoRef.UpsertPassword(ctx, domain.NewPassword{
			UserID:       pr.UserID,
			PasswordHash: newHash,
		}); err != nil {
			return nil, huma.Error500InternalServerError("unable to store password")
		}

		// Clear the forced-password-change flag, if set: an admin-forced
		// reset followed by the user choosing a new password satisfies the
		// "must change" requirement. The password is already stored, so a
		// setter failure must not fail the reset — log and continue.
		if err := repoRef.SetUserMustChangePassword(ctx, pr.UserID, false); err != nil && !errors.Is(err, yautherr.ErrNotFound) {
			p.logger.ErrorContext(ctx, "email-password: clear must_change_password after reset failed", "user_id", pr.UserID, "err", err)
		}

		// Invalidate every session for this user — a /reset-password
		// caller has not authenticated, so no session is preserved.
		if _, err := repoRef.DeleteUserSessions(ctx, pr.UserID); err != nil {
			p.logger.ErrorContext(ctx, "email-password: delete sessions after reset failed", "user_id", pr.UserID, "err", err)
		}
		// ...and every refresh token with them. A reset is the recovery path
		// out of a compromise; leaving bearer refresh tokens alive would let
		// whoever prompted the reset keep minting access tokens on a rolling
		// TTL long after the password they stole stopped working. The reset
		// caller is unauthenticated, so nothing is re-issued here.
		if _, err := repoRef.RevokeAllUserRefreshTokens(ctx, pr.UserID); err != nil {
			p.logger.ErrorContext(ctx, "email-password: revoke refresh tokens after reset failed", "user_id", pr.UserID, "err", err)
		}
		// ...and every OTHER outstanding recovery token. ConsumePasswordReset
		// above burned this one link; a second reset link from an earlier
		// /forgot-password, a magic link, or an unlock token all still sign in
		// or re-set the password. See invalidateRecoveryTokens.
		//
		// The email is needed to reach the magic-link rows (they are keyed by
		// address, not user id). It comes from the `u` the lifecycle gate
		// above already loaded — there is no second lookup to fail now, and no
		// window in which the address could have changed under us.
		p.invalidateRecoveryTokens(ctx, repoRef, pr.UserID, u.Email)

		uid := pr.UserID
		_, _ = host.Emit(ctx, events.AuthEvent{
			Type:      events.EventPasswordReset,
			UserID:    &uid,
			IPAddress: middleware.RequestIP(r),
		})

		return &resetPasswordOutput{Body: resetPasswordResponse{Message: "Password reset."}}, nil
	})
}

// --- helpers (emailpassword) --------------------------------------------

// rawTokenBytes is the entropy for verification / reset tokens.
const rawTokenBytes = 32

// generateRawToken returns (raw, sha256hex, error).
func generateRawToken() (string, string, error) {
	buf := make([]byte, rawTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("emailpassword: read random: %w", err)
	}
	rawToken := base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, hashTokenSHA256(rawToken), nil
}

func hashTokenSHA256(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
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

// recoveryTokenRepo is the slice of the repository invalidateRecoveryTokens
// needs. Declared narrowly so the intent — "delete outstanding recovery
// credentials" — is visible at the call site rather than buried in
// repo.Repository.
type recoveryTokenRepo interface {
	DeleteUnusedPasswordResetsForUser(ctx context.Context, userID string) (int64, error)
	DeleteUnusedMagicLinksForEmail(ctx context.Context, email string) (int64, error)
	DeleteAllUnlockTokensForUser(ctx context.Context, userID string) (int64, error)
}

// invalidateRecoveryTokens deletes every outstanding credential that could
// authenticate this user, or re-set their password, WITHOUT their new password.
//
// Deleting sessions and revoking refresh tokens (#81) closed the credentials a
// signed-in attacker holds. It did not close the ones sitting in an inbox: an
// unclicked /forgot-password link sets a new password outright, a magic link
// signs in outright, and an unlock token clears a lockout that is very likely
// the trace of the attack in progress. Each of those is individually single-use
// and atomically consumed, so nothing here is a race fix — the gap is that
// rotating the password, the control a user reaches for after a compromise, did
// not revoke them in bulk. A leaked reset link outlived the rotation meant to
// close it.
//
// EMAIL VERIFICATION TOKENS ARE DELIBERATELY LEFT ALONE. Unlike the three
// above, consuming one mints no session and changes no credential — it only
// flips email_verified — and the only issuers (registration and
// /resend-verification) bind it to the account's OWN current address, with no
// change-email flow anywhere in the plugin. So a leaked one grants an attacker
// nothing that a password rotation should be closing, while deleting it would
// silently kill the inbox link of a not-yet-verified user who changed their
// password for unrelated reasons, with no signal in the UI that they now need
// to request another.
//
// Failures are logged, never fatal: every caller has already durably committed
// the new password, and failing the request at that point would tell the user
// their password did not change when it did.
func (p *emailPasswordPlugin) invalidateRecoveryTokens(ctx context.Context, repoRef recoveryTokenRepo, userID, email string) {
	if _, err := repoRef.DeleteUnusedPasswordResetsForUser(ctx, userID); err != nil {
		p.logger.ErrorContext(ctx, "email-password: invalidate outstanding password resets failed", "user_id", userID, "err", err)
	}
	if email != "" {
		if _, err := repoRef.DeleteUnusedMagicLinksForEmail(ctx, email); err != nil {
			p.logger.ErrorContext(ctx, "email-password: invalidate outstanding magic links failed", "user_id", userID, "err", err)
		}
	}
	if _, err := repoRef.DeleteAllUnlockTokensForUser(ctx, userID); err != nil {
		p.logger.ErrorContext(ctx, "email-password: invalidate outstanding unlock tokens failed", "user_id", userID, "err", err)
	}
}

// issueVerificationEmail mints a verification token, persists it,
// and sends the link via the configured Mailer. Errors propagate so
// callers can decide whether to surface them.
func (p *emailPasswordPlugin) issueVerificationEmail(ctx context.Context, repoRef interface {
	CreateEmailVerification(ctx context.Context, input domain.NewEmailVerification) error
}, userID, email string) error {
	raw, hash, err := generateRawToken()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := repoRef.CreateEmailVerification(ctx, domain.NewEmailVerification{
		ID:        uuid.NewString(),
		UserID:    userID,
		TokenHash: hash,
		ExpiresAt: now.Add(p.cfg.VerificationTokenTTL),
		CreatedAt: now,
	}); err != nil {
		return err
	}
	link := buildLink(p.cfg.VerificationLinkBaseURL, raw)
	return p.cfg.Mailer.SendVerification(ctx, email, link)
}

// validatePasswordComplexity runs the configured password policy
// against password and falls back to MinPasswordLength when the
// policy zero-value is in effect. Returns a user-facing error or nil.
func (p *emailPasswordPlugin) validatePasswordComplexity(password string) error {
	policy := p.cfg.PasswordPolicy
	// MinPasswordLength acts as a baseline when the policy doesn't
	// set one explicitly — preserves the historical contract.
	if policy.MinLength == 0 {
		policy.MinLength = p.cfg.MinPasswordLength
	}
	if violations := policy.Violations(password); len(violations) > 0 {
		return violations[0]
	}
	return nil
}

// redactEmail masks the local part of an address for logging so error
// logs stay debuggable (domain + first char) without recording full PII.
// "alice@example.com" -> "a***@example.com"; malformed input -> "***".
func redactEmail(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return "***"
	}
	local, domain := email[:at], email[at:]
	if len(local) == 1 {
		return "*" + domain
	}
	return local[:1] + "***" + domain
}

// checkHIBP returns (true, message) when HIBPCheck is enabled, the
// remote API responds, and the password is in a breach. Network
// errors fail-open: callers receive (false, "") and a log line is
// written.
func (p *emailPasswordPlugin) checkHIBP(ctx context.Context, password string) (bool, string) {
	if !p.cfg.HIBPCheck {
		return false, ""
	}
	// Wrap the breach check in an INTERNAL span so the outbound HIBP call is
	// visible as compute/IO; the otelhttp CLIENT span nests under it. Record
	// only the boolean/count outcome — never the password or its hash.
	var count int
	var err error
	_ = telemetry.WithSpan(ctx, "yauth.password.breach_check", trace.SpanKindInternal, func(ctx context.Context) error {
		count, err = p.checker.CheckPwned(ctx, password)
		if err != nil {
			return err
		}
		telemetry.AddEvent(ctx, "hibp.result",
			attribute.Bool("yauth.password.breached", count > 0),
			attribute.Int("yauth.password.breach_count", count),
		)
		return nil
	})
	if err != nil {
		p.logger.WarnContext(ctx, "email-password: HIBP check failed (fail-open)", "err", err)
		return false, ""
	}
	if count <= 0 {
		return false, ""
	}
	suffix := "es"
	if count == 1 {
		suffix = ""
	}
	return true, fmt.Sprintf("This password has been seen in %d data breach%s. Choose a different password.", count, suffix)
}

// checkHistory verifies password is not present in the last
// PasswordPolicy.HistoryCount rotations for userID.
func (p *emailPasswordPlugin) checkHistory(ctx context.Context, repoRef interface {
	GetPasswordHistory(ctx context.Context, userID string, n int) ([]*domain.PasswordHistory, error)
}, userID, password string) error {
	n := p.cfg.PasswordPolicy.HistoryCount
	if n <= 0 {
		return nil
	}
	rows, err := repoRef.GetPasswordHistory(ctx, userID, n)
	if err != nil || len(rows) == 0 {
		return nil
	}
	hashes := make([]string, 0, len(rows))
	for _, row := range rows {
		hashes = append(hashes, row.PasswordHash)
	}
	if err := p.cfg.PasswordPolicy.CheckHistory(password, hashes); err != nil {
		if errors.Is(err, passwordpolicy.ErrPolicyReused) {
			return fmt.Errorf("new password must differ from your last %d passwords", n)
		}
		return err
	}
	return nil
}

// recordHistory appends a hash to the user's password history and
// trims to PasswordPolicy.HistoryCount most-recent rows. Failures are
// logged, never bubbled.
func (p *emailPasswordPlugin) recordHistory(ctx context.Context, repoRef interface {
	AppendPasswordHistory(ctx context.Context, input domain.NewPasswordHistory) error
	TrimPasswordHistory(ctx context.Context, userID string, keep int) (int64, error)
}, userID, oldHash string) {
	n := p.cfg.PasswordPolicy.HistoryCount
	if n <= 0 || oldHash == "" {
		return
	}
	now := time.Now().UTC()
	if err := repoRef.AppendPasswordHistory(ctx, domain.NewPasswordHistory{
		ID:           uuid.NewString(),
		UserID:       userID,
		PasswordHash: oldHash,
		CreatedAt:    now,
	}); err != nil {
		p.logger.ErrorContext(ctx, "email-password: append password history failed", "user_id", userID, "err", err)
		return
	}
	if _, err := repoRef.TrimPasswordHistory(ctx, userID, n); err != nil {
		p.logger.ErrorContext(ctx, "email-password: trim password history failed", "user_id", userID, "err", err)
	}
}
