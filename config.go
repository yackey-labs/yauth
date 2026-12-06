package yauth

import (
	"time"

	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugin"
)

// YAuthConfig holds runtime configuration for yauth-go.
type YAuthConfig struct {
	SessionTTL     time.Duration
	CookieName     string
	CookieDomain   string
	CookieSecure   bool
	CookiePath     string
	CookieSameSite string // "Lax" | "Strict" | "None"

	// BaseURL is the absolute URL the public API is reachable at,
	// e.g. "https://app.example.com". Plugins read this via
	// PluginHost.BaseURL.
	BaseURL string

	// AllowSignups defaults to true. When false, the email-password
	// /register handler responds 403 SIGNUPS_DISABLED.
	AllowSignups bool

	// RequireEmailVerification, when true, refuses a password sign-in
	// (/login, /token and /token/mfa) for an account whose address has not
	// been verified. The email-password plugin's own
	// RequireEmailVerification flag turns on the same requirement, so
	// either one is enough.
	RequireEmailVerification bool

	// AutoAdminFirstUser, when true, promotes the very first registered
	// user to role "admin".
	AutoAdminFirstUser bool

	// CORS holds cross-origin policy. When AllowedOrigins is empty the
	// CORS middleware is not installed.
	CORS CORSConfig

	// CrossSiteWrites controls the cross-site state-change guard: a
	// state-changing request that carries the ambient session cookie and
	// that the BROWSER reports as cross-site is refused at the
	// authenticated chokepoints. See middleware/crosssite.go for the exact
	// rules and for what it deliberately does not cover.
	//
	// The zero value ENABLES it, for the same reason SecurityHeaders does:
	// New() stores the config it is handed verbatim with no defaulting
	// pass, so an opt-in switch would ship the guard dead.
	CrossSiteWrites CrossSiteWriteConfig

	// SecurityHeaders controls the response-header floor the mounted
	// Router applies (nosniff, Referrer-Policy, X-Frame-Options, CSP).
	//
	// The zero value ENABLES it, which is the whole point: New() stores
	// the config it is handed verbatim with no defaulting pass, so an
	// `Enabled bool` here would be false for every embedder that builds
	// its config in Go and the middleware would ship doing nothing. The
	// switch is therefore SecurityHeadersConfig.Disabled — opt out, never
	// opt in. Strict-Transport-Security stays off until HSTS is set.
	SecurityHeaders middleware.SecurityHeadersConfig

	// SessionBinding controls IP and User-Agent hijack detection on
	// cookie-resolved sessions. Disabled by default.
	SessionBinding SessionBindingConfig

	// AllowAdminMachineCallers controls whether bearer or USER-scoped
	// api-key callers can pass RequireAdmin. False (default) = cookie-only.
	// An ORG-scoped api-key (service account) never passes it, opt-in or
	// not: its authority is the org and role recorded on the key, not the
	// global role of the human who minted it.
	AllowAdminMachineCallers bool

	// RateLimit holds per-operation rate-limit windows. Plugins read
	// these via plugin.RateLimitFor when wrapping their handlers; an
	// unset rule falls back to the plugin's own built-in default.
	RateLimit RateLimitConfig

	// TrustedProxies decides whose X-Forwarded-For / X-Real-IP yauth
	// believes when it resolves a request's client IP — the value written
	// to a session's ip_address, to every audit row and every
	// events.AuthEvent.IPAddress, and the key the per-IP rate limiter
	// buckets on.
	//
	// Entries are literal IPs, CIDRs, or the keywords "private", "all" and
	// "none" (see [middleware.ParseTrustedProxies]). EMPTY — the default —
	// means "private": forwarding headers are honoured only from a
	// loopback/RFC1918/link-local peer, which is where a reverse proxy,
	// ingress controller or sidecar lives. A listener clients reach
	// directly sees a public peer, so its headers are ignored and a caller
	// can no longer forge the address recorded against it.
	//
	// Set it when the hop in front of yauth is NOT on private space (a
	// public-IP load balancer, a CDN edge): add its ranges, or "all" to
	// restore unconditional trust.
	TrustedProxies []string
}

// CORSConfig is the runtime CORS policy. See yauthcfg.CORSConfig for
// per-field semantics. Empty AllowedOrigins disables the middleware.
type CORSConfig struct {
	AllowedOrigins   []string
	AllowedMethods   []string
	AllowedHeaders   []string
	AllowCredentials bool
	MaxAge           time.Duration
}

// CrossSiteWriteConfig is the policy for the cross-site state-change guard.
// Both knobs are named verbatim in the refusal body
// (middleware.CrossSiteWriteDetail) so an operator holding nothing but a
// support ticket can find them.
type CrossSiteWriteConfig struct {
	// Allow turns the guard OFF entirely. False (the default) enforces it.
	Allow bool

	// Origins is the list of cross-site origins permitted to make
	// state-changing calls with a session cookie. EMPTY inherits
	// CORS.AllowedOrigins, which is what carries the cross-domain SPA
	// across this change with no new config — such an app must already be
	// listed there, since a credentialed XHR cannot read its response
	// otherwise. Set it explicitly when CORS is terminated by a gateway in
	// front of yauth and CORS.AllowedOrigins is therefore empty.
	Origins []string
}

// SessionBindingConfig is the IP/UA binding policy. Action values are
// "warn" (log + audit, allow), "invalidate" (delete session, return
// unauthorized), or "" (treated as warn — only the bind flag enables
// the check).
type SessionBindingConfig struct {
	BindIP           bool
	BindUA           bool
	IPMismatchAction string
	UAMismatchAction string
}

// RateLimitConfig holds per-operation max + window pairs. Each rule is
// consulted by [plugin.RateLimitFor] when the plugin owning that operation
// wraps its route.
type RateLimitConfig struct {
	Login          RateLimitRule
	Register       RateLimitRule
	ForgotPassword RateLimitRule
	MagicLinkSend  RateLimitRule
	UnlockRequest  RateLimitRule
	MFAVerify      RateLimitRule
	// OAuthToken covers POST /oauth/token and POST /oauth/device/code, and
	// OAuthIntrospect covers POST /oauth/introspect and POST /oauth/revoke.
	// Both are anonymous wire endpoints that reach a 64 MiB argon2id
	// client-secret verification on nothing but a public client_id — see
	// plugin.RateLimitOAuthToken. Neither is given a value in
	// NewDefaultConfig: the zero rule falls through to the defaults
	// oauth2server itself passes to plugin.RateLimitFor, so there is exactly
	// ONE source of truth for the number.
	OAuthToken      RateLimitRule
	OAuthIntrospect RateLimitRule
	// OAuthDeviceVerify covers GET and POST /oauth/device, the user-code entry
	// of the device flow (both methods take and approve a user_code). See plugin.RateLimitOAuthDeviceVerify. Like the two above it
	// has no value here, so oauth2server's own default applies.
	OAuthDeviceVerify RateLimitRule
}

// Rule returns the rule configured for op, and whether op is one this
// config covers. Unknown ops resolve to the zero rule (fall back to the
// plugin's own defaults).
func (c RateLimitConfig) Rule(op plugin.RateLimitOp) (RateLimitRule, bool) {
	switch op {
	case plugin.RateLimitLogin:
		return c.Login, true
	case plugin.RateLimitRegister:
		return c.Register, true
	case plugin.RateLimitForgotPassword:
		return c.ForgotPassword, true
	case plugin.RateLimitMagicLinkSend:
		return c.MagicLinkSend, true
	case plugin.RateLimitUnlockRequest:
		return c.UnlockRequest, true
	case plugin.RateLimitMFAVerify:
		return c.MFAVerify, true
	case plugin.RateLimitOAuthToken:
		return c.OAuthToken, true
	case plugin.RateLimitOAuthIntrospect:
		return c.OAuthIntrospect, true
	case plugin.RateLimitOAuthDeviceVerify:
		return c.OAuthDeviceVerify, true
	}
	return RateLimitRule{}, false
}

// RateLimitRule is one (max, window) pair.
//
// Max is a POINTER so "the operator said nothing" and "the operator said
// zero" stay distinguishable: nil means fall back to the plugin's built-in
// default, and an explicit 0 means no limit — which is what the yaml schema
// has always documented but could not previously express, because a
// zero int was indistinguishable from an omitted key.
type RateLimitRule struct {
	Max    *int
	Window time.Duration
}

// RateLimitMax boxes n for [RateLimitRule.Max]. RateLimitMax(0) is an
// explicit "no limit".
func RateLimitMax(n int) *int { return &n }

// Resolve applies the rule on top of the plugin's built-in defaults,
// returning the (max, window) to enforce. An unset field takes the default;
// max=0 disables the limiter (middleware.RateLimit becomes a passthrough).
func (r RateLimitRule) Resolve(defMax int, defWindow time.Duration) (int, time.Duration) {
	max := defMax
	if r.Max != nil {
		max = *r.Max
	}
	window := defWindow
	if r.Window > 0 {
		window = r.Window
	}
	return max, window
}

// NewDefaultConfig returns sensible dev defaults. Production callers should
// set CookieSecure=true and a non-empty CookieDomain.
func NewDefaultConfig() YAuthConfig {
	return YAuthConfig{
		SessionTTL:     30 * 24 * time.Hour,
		CookieName:     "yauth_session",
		CookieDomain:   "",
		CookieSecure:   false,
		CookiePath:     "/",
		CookieSameSite: "Lax",
		AllowSignups:   true,
		RateLimit: RateLimitConfig{
			Login:          RateLimitRule{Max: RateLimitMax(10), Window: 60 * time.Second},
			Register:       RateLimitRule{Max: RateLimitMax(10), Window: 60 * time.Second},
			ForgotPassword: RateLimitRule{Max: RateLimitMax(5), Window: 60 * time.Second},
			MagicLinkSend:  RateLimitRule{Max: RateLimitMax(5), Window: 60 * time.Second},
			UnlockRequest:  RateLimitRule{Max: RateLimitMax(10), Window: 60 * time.Second},
			MFAVerify:      RateLimitRule{Max: RateLimitMax(10), Window: 60 * time.Second},
		},
	}
}
