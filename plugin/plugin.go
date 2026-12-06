// Package plugin defines the contract a yauth-go plugin must satisfy and the
// PluginHost interface that is passed to plugins when their routes are
// registered. The host gives a plugin access to the repository, the
// authentication middleware, and a small slice of configuration values
// without forcing plugins to depend on the root yauth package (which would
// create an import cycle, since root depends on plugin/).
package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/events"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

// AuthResolver is an alternative identity-resolution path that plugins can
// register with the host. It is a type alias of middleware.AuthResolver so
// that plugins can refer to it as plugin.AuthResolver without taking on a
// direct dependency on the middleware package's other surface area.
//
// See middleware.AuthResolver for the recognized/error contract.
type AuthResolver = middleware.AuthResolver

// PluginHost is the surface plugins use to integrate with the running
// YAuth instance. The root yauth.YAuth implements this interface.
//
// Config values are exposed as individual getters rather than as a config
// struct to avoid an import cycle: yauth root imports plugin/, so plugin/
// cannot import yauth root. Each method below corresponds 1-1 with a field
// on yauth.YAuthConfig.
type PluginHost interface {
	Repo() repo.Repository
	Middleware() *middleware.Middleware

	// Logger returns the host's structured logger — the one the consumer
	// injected via Builder.WithLogger (or slog.Default() if none was set).
	// Plugins MUST log through this rather than the standard log package,
	// slog package-level functions, or os.Stderr, so all yauth output
	// routes through the app's configured handler (level, format, trace
	// correlation). Never nil.
	Logger() *slog.Logger

	SessionTTL() time.Duration
	CookieName() string
	CookieDomain() string
	CookieSecure() bool
	CookiePath() string
	CookieSameSite() http.SameSite

	// SessionBinding returns the deployment-global session-binding
	// flags (BindIP, BindUserAgent). Plugins read these as the
	// inherit-global fallback when resolving an effective per-org
	// auth policy (yauth #92 / yauth-go #21). The mismatch-action
	// knobs are intentionally not exposed — they are middleware
	// implementation detail.
	SessionBinding() (bindIP, bindUserAgent bool)

	// BaseURL returns the absolute URL the API is reachable at, e.g.
	// "https://app.example.com". Empty when not configured. Plugins use
	// it to build outbound links (verification emails, OIDC issuer)
	// when they have no local override.
	BaseURL() string

	// AllowSignups reports whether public registration is enabled.
	// /register returns 403 SIGNUPS_DISABLED when this is false.
	AllowSignups() bool

	// AutoAdminFirstUser reports whether the very first user registered
	// should be promoted to role "admin" automatically.
	AutoAdminFirstUser() bool

	// RegisterEventHandler appends h to the host's auth-event pipeline.
	// Handlers fire in registration order; the first non-Continue decision
	// short-circuits the chain.
	RegisterEventHandler(h events.Handler)

	// RegisterEventGate appends h to the pipeline's GATE stage, which runs
	// to completion before any RegisterEventHandler handler, whatever
	// order the plugins were registered in. Gates fire in their own
	// registration order and short-circuit the same way.
	//
	// Reserved for handlers that decide whether a login may proceed —
	// today only mfa's step-up. The distinction is not cosmetic: a gate
	// answering login.succeeded with RequireMfa is saying "this login has
	// NOT completed", so observers that mutate per-login state (lockout
	// clearing its failure counter) must not already have run. Which of
	// the two happened first used to depend on plugin registration order:
	// mfa before lockout meant an MFA user's counter was never cleared and
	// they were eventually locked out despite always authenticating
	// correctly; lockout before mfa meant wrong TOTP codes were forgiven
	// by the next password login, so MFA brute force went unthrottled.
	RegisterEventGate(h events.Handler)

	// RegisterAuthResolver appends r to the list of alternative identity
	// resolvers consulted by the middleware after the cookie path.
	RegisterAuthResolver(r AuthResolver)

	// PluginNames returns the Name() of every plugin registered on the
	// host, in registration order. Used by the status plugin.
	PluginNames() []string

	// JWTSigner returns the registered JWTSigner, or nil if no asymmetric-
	// JWT plugin is loaded. Plugins that need RS256/ES256 signing (oidc,
	// oauth2-server) should check for nil and refuse to start when absent.
	JWTSigner() JWTSigner

	// JWTSecret returns the HS256 secret used by the bearer plugin, or nil
	// if no bearer plugin is loaded.
	JWTSecret() []byte

	// RegisterMFAVerifier publishes v as the host's second-factor
	// verifier. The mfa plugin calls this from its Routes hook; the
	// contract is "first verifier wins", like SetJWTSigner.
	RegisterMFAVerifier(v MFAVerifier)

	// MFAVerifier returns the registered MFAVerifier, or nil if no MFA
	// plugin is loaded. Plugins that complete a login outside the cookie
	// flow (bearer) must look it up lazily inside their handlers —
	// plugin registration order is not guaranteed.
	MFAVerifier() MFAVerifier

	// Emit fans an AuthEvent through every registered events.Handler in
	// registration order. The first non-Continue decision short-circuits
	// and is returned to the caller; the caller is responsible for
	// honoring the decision (writing a Block response, branching to MFA,
	// etc.). A handler error also short-circuits and is returned with that
	// handler's decision. A caller whose decision gates issuing a
	// credential must not read that as Continue: use [EmitFailClosed].
	Emit(ctx context.Context, event events.AuthEvent) (events.Decision, error)

	// RateLimit returns a middleware that enforces a fixed-window rate
	// limit on the wrapped handler, with the max/window the CALLER picks.
	// max<=0 or window<=0 disables the limiter — callers can pass the
	// configured rule without branching.
	//
	// Prefer [RateLimitFor] for any operation the operator can configure
	// (rate_limit.* in yauth.yaml); reach for this one only for a route
	// that has no configuration surface of its own.
	RateLimit(name string, max int, window time.Duration) func(http.Handler) http.Handler
}

// RateLimitOp names an operation whose rate-limit rule an operator can set
// under rate_limit.* in yauth.yaml. The string value IS the yaml key.
//
// Several routes may share one op — /login and the bearer /token run the
// same password check, /mfa/verify and /token/mfa the same challenge — and
// they deliberately share ONE bucket per client IP, so alternating between
// routes cannot double an attacker's budget.
type RateLimitOp string

const (
	RateLimitLogin          RateLimitOp = "login"
	RateLimitRegister       RateLimitOp = "register"
	RateLimitForgotPassword RateLimitOp = "forgot_password"
	RateLimitMagicLinkSend  RateLimitOp = "magic_link_send"
	RateLimitUnlockRequest  RateLimitOp = "unlock_request"
	RateLimitMFAVerify      RateLimitOp = "mfa_verify"
	// RateLimitOAuthToken meters the OAuth2 wire endpoints that MINT or
	// REQUEST a credential: POST /oauth/token and POST /oauth/device/code.
	//
	// /oauth/token needs no credential to reach expensive work: a client_id
	// is public by construction (it is in every /authorize URL, every RFC
	// 7591 registration response and the RFC 8414 metadata document), and
	// authenticateClient looks the client up and runs a 64 MiB argon2id
	// verification BEFORE it ever checks whether the client is registered
	// for the grant. So an anonymous caller could pin 64 MiB of RSS per
	// in-flight request, and guess client secrets with no ceiling while
	// doing it. /oauth/device/code takes no client authentication at all and
	// writes one device-code row per request.
	RateLimitOAuthToken RateLimitOp = "oauth_token"
	// RateLimitOAuthIntrospect meters the two endpoints a RESOURCE SERVER
	// calls about a token it already holds: POST /oauth/introspect and POST
	// /oauth/revoke. They reach the same argon2 verify, but their legitimate
	// call rate is per-inbound-request rather than per-login, so they get a
	// separate and more generous bucket — sharing one with /oauth/token
	// would let login traffic starve introspection from the same address.
	RateLimitOAuthIntrospect RateLimitOp = "oauth_introspect"
	// RateLimitOAuthDeviceVerify meters GET and POST /oauth/device, where a signed-in
	// user types the user_code a device showed them. A user_code is short by
	// design, so this is the route someone guessing codes would hammer to
	// approve another person's device for themselves. oauth2server also keeps
	// a per-user budget on the same route, so changing address does not reset
	// the count.
	RateLimitOAuthDeviceVerify RateLimitOp = "oauth_device_verify"
)

// RateLimitConfigurer is the optional extension a PluginHost implements to
// answer with the OPERATOR-CONFIGURED rule for an operation. It is kept off
// [PluginHost] so third-party hosts and the plugins' own test doubles keep
// compiling; those fall back to the plugin's built-in defaults.
//
// *yauth.YAuth implements it.
type RateLimitConfigurer interface {
	// RateLimitForOp returns the limiter for op, applying the plugin's
	// defMax/defWindow wherever the operator configured nothing. An
	// explicitly configured max of 0 means "no limit" and MUST yield a
	// passthrough.
	RateLimitForOp(op RateLimitOp, defMax int, defWindow time.Duration) func(http.Handler) http.Handler
}

// RateLimitFor returns the limiter a plugin should wrap the route for op
// with: the operator's configured rule when the host can supply one,
// otherwise the plugin's own defaults. The bucket is op itself, which is
// what makes the routes of one operation share a budget by construction
// rather than by convention.
//
// This is the call every configurable public route must use. Wrapping with
// host.RateLimit and literal numbers instead is what made rate_limit.*
// inert — an operator who tightened rate_limit.login to 3 still got 10.
func RateLimitFor(host PluginHost, op RateLimitOp, defMax int, defWindow time.Duration) func(http.Handler) http.Handler {
	if c, ok := host.(RateLimitConfigurer); ok {
		return c.RateLimitForOp(op, defMax, defWindow)
	}
	return host.RateLimit(string(op), defMax, defWindow)
}

// AllowRecipient meters an operation against the RECIPIENT of the mail it is
// about to send, and reports whether this send is still within budget.
//
// [RateLimitFor] and the middleware underneath it key every bucket
// name+":"+clientIP (middleware/ratelimit.go). That is the right budget for a
// credential-guessing route, and the wrong one for a route whose whole effect
// lands in somebody else's inbox: the email in the request body — the thing
// deciding who receives the mail — never enters the key, so the budget belongs
// to the SENDER and the recipient absorbs the sum of every sender's. Five a
// minute from each of 256 hosts in a /24 is over a thousand DKIM-signed
// messages a minute into one mailbox, from the operator's own domain, and with
// magic-link signup enabled the address need not even exist locally, so the
// target can be an arbitrary third party. /forgot-password has a second-order
// version: it retires the victim's live reset link on every request, so the
// flood also denies the recovery it is impersonating.
//
// This is a SECOND bucket, layered on top of the per-IP one, not a replacement
// — the per-IP limiter still does its own job.
//
// The key hashes the normalised address, so no PII lands in
// yauth_rate_limits.key (which is exported, dumped and backed up like any
// other table).
//
// Buckets are PER OP. Sharing one across /forgot-password, /resend-verification
// and /magic-link/send would let an attacker burn a victim's forgot-password
// budget and take their magic-link sign-in down with it.
//
// Fails OPEN on a repo error, exactly as middleware.RateLimit does: a
// rate-limit backend that is down must not take password recovery with it.
//
// Callers MUST answer a false with their ordinary neutral 200, never a 429 —
// a distinguishable refusal hands back the account-existence answer the
// neutral body exists to withhold.
func AllowRecipient(ctx context.Context, host PluginHost, op RateLimitOp, email string, max int, window time.Duration) bool {
	if host == nil || max <= 0 || window <= 0 {
		return true
	}
	r := host.Repo()
	if r == nil {
		return true
	}
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	key := "recipient:" + string(op) + ":" + hex.EncodeToString(sum[:])
	res, err := r.CheckRateLimit(ctx, key, max, window)
	if err != nil {
		return true
	}
	return res.Allowed
}

// MFAVerifier completes a second-factor challenge that an events.Handler
// opened with an events.RequireMfa decision. The mfa plugin registers an
// implementation via PluginHost.RegisterMFAVerifier; plugins that finish a
// login without a cookie session (bearer's /token) retrieve it via
// PluginHost.MFAVerifier and MUST refuse the exchange when it is nil, so a
// challenge can never be waved through by a deployment that dropped the mfa
// plugin.
//
// This mirrors the JWTSigner brokering pattern: one plugin supplies a
// capability, another consumes it, and neither imports the other.
type MFAVerifier interface {
	// VerifyPendingChallenge consumes the pending session identified by
	// pendingSessionID and validates code against the user's second
	// factor (TOTP or a backup code). It returns the authenticated account,
	// as read before the code was checked, with ok=true only when both
	// succeed. A caller that issues a session or tokens for it passes that
	// account to auth.ClaimedSince (or auth.IssueSessionUnlessClaimed) once
	// they are stored.
	//
	// ok=false covers every credential-level failure — unknown, expired
	// or already-consumed pending session, a pending session opened before
	// the account was claimed by its mailbox owner, wrong code — and callers MUST
	// answer with a single opaque 401 so the cases stay
	// indistinguishable. A non-nil error means a backend failure (500),
	// never a failed verification.
	//
	// The pending session is single-use and is consumed even when the
	// code turns out to be wrong, so a challenge cannot be brute-forced.
	VerifyPendingChallenge(ctx context.Context, pendingSessionID, code string) (user *domain.User, ok bool, err error)
}

// UserFactorVerifier is the OPTIONAL extension an MFAVerifier implements to
// check a second-factor code for an ALREADY-AUTHENTICATED user — step-up,
// rather than the completion of a login challenge. It is kept off
// [MFAVerifier] deliberately: that is a public interface a deployment may
// implement itself, and adding a method to it would break every external
// implementer at compile time. Consumers type-assert for it, the same way
// [RateLimitFor] does for [RateLimitConfigurer], and MUST fail CLOSED when
// the assertion does not hold — a verifier that cannot answer the question
// is not permission to skip it.
//
// The passkey plugin consumes this: enrolling an authenticator on an account
// that already has a verified factor has to present that factor, and passkey
// must not import the mfa plugin to ask.
type UserFactorVerifier interface {
	// VerifyUserCode reports whether code is a currently valid second
	// factor for userID — a TOTP code (single-use: an accepted code's time
	// step is spent) or an unused backup code (which it burns).
	//
	// ok=false is a wrong code and nothing else; a non-nil error is a
	// backend failure (500). Implementations report the failed guess to the
	// event pipeline themselves, so an account lock counts brute force here
	// exactly as it does on the login path and no caller can forget to.
	VerifyUserCode(ctx context.Context, userID, code string) (ok bool, err error)
}

// EmitFailClosed emits ev for a step whose decision gates issuing a
// credential — login.attempt and login.succeeded — and turns a pipeline
// error into events.Undecided(), a generic 500. A handler that cannot reach
// its decision (the MFA gate unable to read whether the account has a second
// factor) has not approved the sign-in, so the caller's existing Block branch
// refuses and issues nothing. A handler that refused and also errored keeps
// its own refusal: its status and message are the answer it chose.
func EmitFailClosed(ctx context.Context, host PluginHost, ev events.AuthEvent) events.Decision {
	dec, err := host.Emit(ctx, ev)
	if err == nil {
		return dec
	}
	host.Logger().ErrorContext(ctx, "yauth: an auth event handler failed; refusing the sign-in",
		"event", string(ev.Type), "err", err)
	if dec.Kind == events.DecisionKindBlock {
		return dec
	}
	return events.Undecided()
}

// RunFederatedLogin runs the login half of the auth-event pipeline for a
// login completed by an EXTERNAL identity provider — the oauth client, the
// SSO OIDC relying party and the SSO SAML service provider — and reports
// whether the login may proceed. A nil error means "issue the session"; a
// non-nil error is a huma error the caller must return unchanged.
//
// Those three flows end in a browser redirect (or a bodyless 302), so
// unlike the cookie password login they cannot hand the caller a
// {require_mfa, pending_session_id} challenge to answer — there is no
// response body to put it in, and no redirect contract for carrying it.
// Both decisions are still honoured, they just have fewer shapes to land in:
//
//   - Block → the mapped status, no session. This is unconditional: a
//     locked account must not obtain a session by any route, and before
//     this the decision was discarded and the cookie was set anyway.
//   - RequireMfa → 403, no session, when satisfiesMFA is false. Failing
//     closed is the only honest option on a flow that cannot carry the
//     challenge.
//
// satisfiesMFA=true (each plugin's default, preserving today's behaviour)
// declares the IdP's own authentication to BE the second factor. It is
// asserted in the event via events.MFACompleted() rather than by dropping
// the decision: the marker stands mfa's gate down instead of minting a
// challenge no one will answer, and lets observers such as lockout see a
// COMPLETED login, which is what clears the failure counter. Dropping the
// decision — the old behaviour — did neither, so an MFA-enrolled user's
// lockout counter was never cleared by a federated login.
func RunFederatedLogin(
	ctx context.Context,
	host PluginHost,
	satisfiesMFA bool,
	userID, email string,
	ip *string,
	method string,
) error {
	uid := userID
	em := email
	m := method

	// Account lifecycle gate. The three federated callbacks resolve the
	// identity by hand and each checked only user.Banned, so a suspended
	// (offboarded) or staged (start date not yet reached) account still
	// opened a full session through Google or a corporate IdP — while the
	// cookie middleware, the bearer resolver and OAuth2 introspection all
	// apply the tri-state domain.User.CanAuthenticate. It lives here rather
	// than at each callback so the flows cannot drift apart again, and it
	// runs before any event is emitted: a suspended account is an
	// administrative state, not a failed credential, so it must not feed
	// lockout counters or read as a login attempt to observers.
	if err := federatedUserCanAuthenticate(ctx, host, userID); err != nil {
		return err
	}

	attempt := events.AuthEvent{
		Type:      events.EventLoginAttempt,
		UserID:    &uid,
		IPAddress: ip,
		Method:    &m,
	}
	if em != "" {
		attempt.Email = &em
	}
	// login.attempt is what lockout answers with Block; its onSucceeded
	// only ever clears state. Without this event a locked account could
	// still open a session through an external IdP.
	if dec := EmitFailClosed(ctx, host, attempt); dec.Kind == events.DecisionKindBlock {
		return huma.NewError(decisionStatus(dec), decisionMessage(dec))
	}

	succeeded := attempt
	succeeded.Type = events.EventLoginSucceeded
	if satisfiesMFA {
		succeeded.Metadata = events.MFACompleted()
	}
	dec := EmitFailClosed(ctx, host, succeeded)
	switch dec.Kind {
	case events.DecisionKindBlock:
		return huma.NewError(decisionStatus(dec), decisionMessage(dec))
	case events.DecisionKindRequireMfa:
		return huma.Error403Forbidden("multi-factor authentication is required and cannot be completed on this login method")
	}
	return nil
}

// federatedUserCanAuthenticate fails a federated login CLOSED unless the
// resolved account may currently authenticate. A missing user is a refusal
// too — the callbacks pass an id they just created or read, so "not found"
// means the account went away underneath the flow, which is not a session
// we should issue. A backend error is a 500 rather than a silent pass: an
// unreadable account state cannot be read as "allowed".
//
// The message deliberately does not distinguish suspended from staged from
// missing; an external IdP's user has no business learning which.
func federatedUserCanAuthenticate(ctx context.Context, host PluginHost, userID string) error {
	u, err := host.Repo().GetUserByID(ctx, userID)
	if err != nil || u == nil {
		if errors.Is(err, yautherr.ErrNotFound) || u == nil {
			return huma.Error403Forbidden("this account is not permitted to sign in")
		}
		return huma.Error500InternalServerError("unable to load account")
	}
	if !u.CanAuthenticate(time.Now().UTC()) {
		return huma.Error403Forbidden("this account is not permitted to sign in")
	}
	return nil
}

// decisionStatus / decisionMessage map a Block decision onto an HTTP
// response the same way the email-password, bearer and mfa login paths do,
// so a lockout 429 reads identically wherever a login is finished.
func decisionStatus(d events.Decision) int {
	if d.BlockStatus == 0 {
		return http.StatusForbidden
	}
	return d.BlockStatus
}

func decisionMessage(d events.Decision) string {
	if d.BlockMessage == "" {
		return "request blocked"
	}
	return d.BlockMessage
}

// JWTSigner is the abstraction asymmetric-JWT and OIDC plugins use to
// produce and validate signed tokens. The asymjwt plugin registers an
// implementation via PluginHost; other plugins (oidc, oauth2-server)
// retrieve it via PluginHost.JWTSigner.
//
// Algo returns the JWS alg header ("HS256", "RS256", "ES256"). KID is the
// key ID embedded in headers and JWKS entries. PublicJWKS returns the
// JSON-encoded JWKS document for the public verification key (HS256
// signers may return an empty JWKS).
type JWTSigner interface {
	Sign(claims map[string]any) (string, error)
	Verify(token string) (map[string]any, error)
	Algo() string
	KID() string
	PublicJWKS() ([]byte, error)
}

// Router is the subset of *http.ServeMux that plugins use to register their
// handlers inside Routes. It is an interface (rather than the concrete
// *http.ServeMux) so the root yauth package retains the freedom to wrap the mux
// without touching plugins. The real *http.ServeMux satisfies this interface.
//
// The two methods are exactly the ones plugins call (Handle / HandleFunc with
// the Go 1.22 "METHOD /path" pattern syntax). If a future plugin needs another
// ServeMux method inside Routes, add it here.
type Router interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// Plugin extends yauth with new routes mounted under a prefix.
// Implementations should register handlers via the Go 1.22 ServeMux pattern API.
//
// Routes is called once during YAuth.Build(). The plugin should register
// every handler it owns onto mux using prefix as the path root (typically
// the empty string when the YAuth router is later mounted under a parent
// prefix via http.StripPrefix).
//
// api is the huma.API used by huma-native (typed) operations. Plugins
// migrated to huma serving call huma.Register(api, ...); plugins still on
// net/http ignore it and register onto mux as before. Both register against
// the same underlying mux, so the two styles coexist during the migration.
type Plugin interface {
	Name() string
	Routes(host PluginHost, mux Router, api huma.API, prefix string)
}

// ShutdownAware is an optional interface plugins implement when they own
// background goroutines, network clients, or other resources that need to
// drain on process exit. YAuth.Shutdown invokes Shutdown(ctx) on every
// registered plugin that satisfies this interface, in registration order,
// and returns the first non-nil error.
//
// Implementations must honor ctx — if ctx is cancelled before the
// background work drains, Shutdown should return ctx.Err() so callers
// know the drain was incomplete.
type ShutdownAware interface {
	Shutdown(ctx context.Context) error
}

// EmailVerificationPolicy is implemented by a host, or by a plugin, that can
// require a verified email address before a password sign-in completes.
// It is a separate interface rather than a PluginHost method so existing
// PluginHost implementations keep compiling.
type EmailVerificationPolicy interface {
	RequireEmailVerification() bool
}

// RequireEmailVerification reports whether host refuses password sign-ins
// for accounts with an unverified address. A host that does not implement
// EmailVerificationPolicy requires nothing.
func RequireEmailVerification(host PluginHost) bool {
	p, ok := host.(EmailVerificationPolicy)
	return ok && p.RequireEmailVerification()
}
