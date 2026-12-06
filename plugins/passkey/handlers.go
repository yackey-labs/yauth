package passkey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/events"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/repo"
	"github.com/yackey-labs/yauth/yautherr"
)

// challengeTTL is how long a /begin challenge remains valid. WebAuthn
// ceremonies are interactive and typically complete within seconds; five
// minutes is generous and matches the pattern used by other yauth plugins.
const challengeTTL = 5 * time.Minute

const (
	regChallengePrefix   = "passkey_reg:"
	loginChallengePrefix = "passkey_auth:"
)

// --- response shapes ----------------------------------------------------

// emptyOutput carries no body. The delete route returns it to drive a 204 via
// DefaultStatus; the list route (still wired with StashHTTPHuma) writes its
// success response directly onto the stashed http.ResponseWriter and returns
// this so huma adds no body of its own.
type emptyOutput struct{}

// passkeyInput is the zero-field input for list (a GET whose pagination is
// parsed from the stashed *http.Request); huma never consumes a body for it.
// register/begin has its own input struct now — it reads a step-up header
// that has no business in the list operation's schema.
type passkeyInput struct{}

// reqRespFromCtx recovers the *http.Request and http.ResponseWriter stashed by
// StashHTTPHuma. Used by login/finish (which sets a session cookie on the
// writer) and list (which writes its paginated body directly); both are always
// present there and the guard keeps it safe.
func reqRespFromCtx(ctx context.Context) (*http.Request, http.ResponseWriter, error) {
	r := middleware.HTTPRequestFromContext(ctx)
	w := middleware.HTTPResponseFromContext(ctx)
	if r == nil || w == nil {
		return nil, nil, huma.Error500InternalServerError("request unavailable")
	}
	return r, w, nil
}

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

// loadCredentialsForUser pulls every stored credential for a user and
// JSON-decodes them into the in-memory webauthn.Credential representation.
func loadCredentialsForUser(ctx context.Context, r repo.Repository, userID string) ([]webauthn.Credential, []*domain.WebauthnCredential, error) {
	rows, err := r.GetPasskeysByUserID(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal(row.Credential, &c); err != nil {
			return nil, nil, fmt.Errorf("passkey: decode credential %s: %w", row.ID, err)
		}
		creds = append(creds, c)
	}
	return creds, rows, nil
}

// --- /passkeys/register/begin -------------------------------------------

// passkeyRegisterBeginResponse mirrors the Rust spec: returns the WebAuthn
// CredentialCreation options at the top level, with a challenge_id used
// to correlate with the matching /finish call.
type passkeyRegisterBeginResponse struct {
	ChallengeID string                       `json:"challenge_id"`
	Options     *protocol.CredentialCreation `json:"options"`
}

// passkeyRegisterBeginOutput is the huma-native typed output. The WebAuthn
// options contain '&'/'<'/'>' in some fields; huma's escape-disabled Body
// marshaler is semantically identical to the legacy escaping encoder, so a
// native Output is safe here (no Set-Cookie forces the raw writer).
type passkeyRegisterBeginOutput struct {
	Body passkeyRegisterBeginResponse
}

// StepUpRequiredDetail is the `detail` returned (with HTTP 403) when passkey
// enrolment needs the account's current second factor and none was supplied.
//
// The literal is deliberately byte-identical to mfa.StepUpRequiredDetail:
// clients match ONE string to know "prompt for a code and retry with
// X-MFA-Code", and passkey must not import the mfa plugin (it is optional,
// and the dependency would run the wrong way) to share the constant.
const StepUpRequiredDetail = "current mfa code required"

// StepUpHeader is the request header carrying that code — the same header
// the mfa management routes read, for the same reason.
const StepUpHeader = "X-MFA-Code"

// passkeyRegisterBeginInput is register/begin's OWN input, carrying the
// optional step-up header. It is not folded into the shared passkeyInput
// because that struct is also the input for passkey-list, whose OpenAPI
// schema should not grow an MFA parameter it never reads.
//
// Optional at the schema level: the header is only REQUIRED for an account
// that already has a verified factor, which a schema cannot express.
type passkeyRegisterBeginInput struct {
	Code string `header:"X-MFA-Code" required:"false" doc:"Current TOTP code or an unused backup code. Required when the account already has a verified second factor: adding an authenticator is a change to how the account authenticates, so it must be proved with the factor being added to."`
}

// requireFactorForEnrolment demands the account's existing second factor
// before another authenticator is added to it.
//
// A session cookie is not evidence that the holder still possesses the
// account's second factor — a stolen cookie is precisely the case where they
// do not. Because Config.SatisfiesMFA defaults true, an enrolled passkey then
// logs in on its own and plugins/mfa's login gate stands down on
// ev.MFAVerified() before it ever looks the victim's TOTP up: enrolling a
// passkey was a permanent, unchallenged bypass of the very step-up that
// /mfa/totp/delete and /mfa/backup-codes/regenerate enforce. Same guard,
// sibling plugin.
//
// It is a NO-OP for an account with no verified factor: first-time enrolment
// has nothing to prove, and demanding proof would leave a factorless account
// unable to enrol at all.
//
// Gating /begin ONLY is sufficient, and gating /finish as well would break
// the feature: /begin stores the ceremony under a single-use challenge that
// /finish consumes (bound to the user through webauthn.SessionData.UserID),
// so a stepped-up /begin is already a precondition of /finish — while
// mfa.verifyCode spends the TOTP step it accepts, so a code proved at /begin
// is dead by the time a WebAuthn ceremony seconds later reaches /finish. The
// user would have to wait out a 30s window and be prompted twice, or burn two
// backup codes.
func (p *passkeyPlugin) requireFactorForEnrolment(ctx context.Context, host plugin.PluginHost, userID, code string) error {
	verified := true
	row, err := host.Repo().GetTOTPByUserID(ctx, userID, &verified)
	if err != nil {
		if errors.Is(err, yautherr.ErrNotFound) {
			return nil
		}
		return huma.Error500InternalServerError("unable to load totp")
	}
	if row == nil {
		return nil
	}
	if code == "" {
		return huma.Error403Forbidden(StepUpRequiredDetail)
	}
	// FAIL CLOSED when nothing can check the code. A deployment running mfa
	// (the account has a verified factor, so it is) always publishes a
	// verifier implementing the optional interface; if that ever stops being
	// true, the answer is "cannot prove it" and not "need not prove it".
	v, ok := host.MFAVerifier().(plugin.UserFactorVerifier)
	if !ok || v == nil {
		return huma.Error403Forbidden(StepUpRequiredDetail)
	}
	ok, err = v.VerifyUserCode(ctx, userID, code)
	if err != nil {
		return huma.Error500InternalServerError("unable to verify mfa code")
	}
	if !ok {
		// The verifier has already reported the failed guess to the event
		// pipeline, so lockout counts it. The route is metered on the shared
		// mfa_verify bucket (see Routes) so this 403 is not a free oracle.
		return huma.Error403Forbidden("invalid mfa code")
	}
	return nil
}

// requireVerifiedAddress refuses to register a passkey on an account whose
// address was never proved, so whoever registered someone else's address
// cannot plant a credential that also counts as a second factor.
func requireVerifiedAddress(au *domain.AuthUser) error {
	if !au.User.EmailVerified {
		return huma.Error403Forbidden("verify your email address before adding a passkey")
	}
	return nil
}

func (p *passkeyPlugin) handleRegisterBegin(host plugin.PluginHost) func(context.Context, *passkeyRegisterBeginInput) (*passkeyRegisterBeginOutput, error) {
	return func(ctx context.Context, in *passkeyRegisterBeginInput) (*passkeyRegisterBeginOutput, error) {
		au, ok := middleware.AuthUserFromContext(ctx)
		if !ok || au == nil {
			return nil, huma.Error401Unauthorized("not authenticated")
		}
		if err := requireVerifiedAddress(au); err != nil {
			return nil, err
		}
		repoRef := host.Repo()

		if err := p.requireFactorForEnrolment(ctx, host, au.User.ID, in.Code); err != nil {
			return nil, err
		}

		creds, _, err := loadCredentialsForUser(ctx, repoRef, au.User.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to load credentials")
		}
		pu := newPasskeyUser(&au.User, creds)

		options, sess, err := p.wa.BeginRegistration(pu)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to begin registration")
		}

		sessJSON, err := json.Marshal(sess)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to encode session")
		}
		reqID := uuid.NewString()
		if err := repoRef.SetChallenge(ctx, regChallengePrefix+reqID, string(sessJSON), challengeTTL); err != nil {
			return nil, huma.Error500InternalServerError("unable to store challenge")
		}

		return &passkeyRegisterBeginOutput{Body: passkeyRegisterBeginResponse{ChallengeID: reqID, Options: options}}, nil
	}
}

// --- /passkeys/register/finish ------------------------------------------

// passkeyRegisterFinishRequest is the native huma Body for register/finish.
// challenge_id and credential are validated to a business-400 below, so they
// carry omitempty (a missing field must reach that check, not a huma 422); the
// sentinel rejects unknown fields with a 422. Credential is json.RawMessage so
// the inner attestation JSON object binds verbatim (huma schemas it as an open
// schema, no base64 coercion).
type passkeyRegisterFinishRequest struct {
	ChallengeID string          `json:"challenge_id,omitempty"`
	Name        string          `json:"name,omitempty"`
	Credential  json.RawMessage `json:"credential,omitempty"`
	_           struct{}        `json:"-" additionalProperties:"false"`
}

type passkeyRegisterFinishInput struct {
	Body passkeyRegisterFinishRequest
}

type passkeyRegisterFinishResponse struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type passkeyRegisterFinishOutput struct {
	Body passkeyRegisterFinishResponse
}

func (p *passkeyPlugin) handleRegisterFinish(host plugin.PluginHost) func(context.Context, *passkeyRegisterFinishInput) (*passkeyRegisterFinishOutput, error) {
	return func(ctx context.Context, in *passkeyRegisterFinishInput) (*passkeyRegisterFinishOutput, error) {
		au, ok := middleware.AuthUserFromContext(ctx)
		if !ok || au == nil {
			return nil, huma.Error401Unauthorized("not authenticated")
		}
		if err := requireVerifiedAddress(au); err != nil {
			return nil, err
		}
		req := in.Body
		if req.ChallengeID == "" || len(req.Credential) == 0 {
			return nil, huma.Error400BadRequest("challenge_id and credential are required")
		}

		repoRef := host.Repo()

		ch, err := repoRef.ConsumeChallenge(ctx, regChallengePrefix+req.ChallengeID)
		if err != nil || ch == nil {
			return nil, huma.Error400BadRequest("registration challenge not found or expired")
		}
		var sess webauthn.SessionData
		if err := json.Unmarshal([]byte(ch.Value), &sess); err != nil {
			return nil, huma.Error500InternalServerError("unable to decode session")
		}

		creds, _, err := loadCredentialsForUser(ctx, repoRef, au.User.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to load credentials")
		}
		pu := newPasskeyUser(&au.User, creds)

		parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(req.Credential))
		if err != nil {
			return nil, huma.Error400BadRequest("invalid attestation response: " + err.Error())
		}
		credential, err := p.wa.CreateCredential(pu, sess, parsed)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}

		credJSON, err := json.Marshal(credential)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to encode credential")
		}

		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "Passkey"
		}
		var aaguid *string
		if len(credential.Authenticator.AAGUID) > 0 {
			s := uuidFromBytes(credential.Authenticator.AAGUID)
			aaguid = &s
		}

		now := time.Now().UTC()
		credID := uuid.NewString()
		if err := repoRef.CreatePasskey(ctx, domain.NewWebauthnCredential{
			ID:         credID,
			UserID:     au.User.ID,
			Name:       name,
			AAGUID:     aaguid,
			DeviceName: nil,
			Credential: credJSON,
			CreatedAt:  now,
		}); err != nil {
			return nil, huma.Error500InternalServerError("unable to store credential")
		}

		return &passkeyRegisterFinishOutput{Body: passkeyRegisterFinishResponse{
			ID:        credID,
			Name:      name,
			CreatedAt: now,
		}}, nil
	}
}

// --- /passkey/login/begin -----------------------------------------------

type passkeyLoginBeginRequest struct {
	Email string   `json:"email,omitempty"`
	_     struct{} `json:"-" additionalProperties:"false"`
}

// passkeyLoginBeginInput is the native huma input. Body is a POINTER so a
// missing/empty request body is allowed (huma leaves it nil) — the discoverable
// flow posts no body. A non-pointer Body would 422 on an empty body.
type passkeyLoginBeginInput struct {
	Body *passkeyLoginBeginRequest
}

type passkeyLoginBeginResponse struct {
	ChallengeID string                        `json:"challenge_id"`
	Options     *protocol.CredentialAssertion `json:"options"`
}

type passkeyLoginBeginOutput struct {
	Body passkeyLoginBeginResponse
}

func (p *passkeyPlugin) handleLoginBegin(host plugin.PluginHost) func(context.Context, *passkeyLoginBeginInput) (*passkeyLoginBeginOutput, error) {
	return func(ctx context.Context, in *passkeyLoginBeginInput) (*passkeyLoginBeginOutput, error) {
		repoRef := host.Repo()
		var email string
		if in.Body != nil {
			email = strings.TrimSpace(strings.ToLower(in.Body.Email))
		}

		var (
			options *protocol.CredentialAssertion
			sess    *webauthn.SessionData
			err     error
		)

		if email != "" {
			user, lookupErr := repoRef.GetUserByEmail(ctx, email)
			if lookupErr != nil && !errors.Is(lookupErr, yautherr.ErrNotFound) {
				return nil, huma.Error500InternalServerError("unable to look up user")
			}
			if user != nil {
				creds, _, loadErr := loadCredentialsForUser(ctx, repoRef, user.ID)
				if loadErr != nil {
					return nil, huma.Error500InternalServerError("unable to load credentials")
				}
				if len(creds) > 0 {
					pu := newPasskeyUser(user, creds)
					options, sess, err = p.wa.BeginLogin(pu)
				}
			}
		}
		if options == nil {
			options, sess, err = p.wa.BeginDiscoverableLogin()
		}
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to begin login")
		}
		// An address that resolved to no usable passkey has so far produced an
		// EMPTY allowCredentials while a known one produced a populated list —
		// a free, unlimited, unauthenticated account-existence oracle on a
		// route that is not even rate-limited. Fill the empty case with decoys
		// derived deterministically from the address so the two answers have
		// the same shape. See decoy.go for what this does and does not buy.
		//
		// Only the email-addressed flow gets decoys: a request with no email at
		// all is the discoverable ("usernameless") ceremony, which asserts
		// nothing about any address and is correct to leave empty.
		if email != "" && options != nil && len(options.Response.AllowedCredentials) == 0 {
			options.Response.AllowedCredentials = decoyCredentials(host.JWTSecret(), email)
		}

		sessJSON, err := json.Marshal(sess)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to encode session")
		}
		reqID := uuid.NewString()
		if err := repoRef.SetChallenge(ctx, loginChallengePrefix+reqID, string(sessJSON), challengeTTL); err != nil {
			return nil, huma.Error500InternalServerError("unable to store challenge")
		}

		return &passkeyLoginBeginOutput{Body: passkeyLoginBeginResponse{ChallengeID: reqID, Options: options}}, nil
	}
}

// --- /passkey/login/finish ----------------------------------------------

// passkeyLoginFinishRequest is the native huma Body. challenge_id and
// credential are validated to a business-400 below, so they carry omitempty (a
// missing field must reach that check, not a huma 422); the sentinel rejects
// unknown fields with a 422. Credential is json.RawMessage so the inner
// assertion JSON object binds verbatim.
type passkeyLoginFinishRequest struct {
	ChallengeID string          `json:"challenge_id,omitempty"`
	Credential  json.RawMessage `json:"credential,omitempty"`
	_           struct{}        `json:"-" additionalProperties:"false"`
}

type passkeyLoginFinishInput struct {
	Body passkeyLoginFinishRequest
}

// passkeyLoginFinishResponse wraps the authenticated user under `user`. The
// session cookie is set on the stashed response writer.
//
// When a handler answers the login with events.RequireMfa (which needs
// Config.SatisfiesMFA=false, or a consumer's own handler) the login is
// NOT finished: `user` is omitted, no session is created, NO Set-Cookie is
// written, and the body carries {require_mfa, pending_session_id} — the
// same field names the cookie password login and bearer /token use. The
// caller finishes at POST /mfa/verify.
type passkeyLoginFinishResponse struct {
	User *passkeyLoginFinishUser `json:"user,omitempty"`
	// RequireMfa reports that a second factor is outstanding. Present
	// only on the challenge response.
	RequireMfa bool `json:"require_mfa,omitempty"`
	// PendingSessionID identifies the challenge to complete at
	// POST /mfa/verify. Present only on the challenge response.
	PendingSessionID string `json:"pending_session_id,omitempty"`
}

// passkeyLoginFinishOutput wraps the response body so huma marshals it after the
// handler sets the session cookie on the stashed writer.
type passkeyLoginFinishOutput struct {
	Body passkeyLoginFinishResponse
}

type passkeyLoginFinishUser struct {
	ID            string  `json:"id"`
	Email         string  `json:"email"`
	DisplayName   *string `json:"display_name,omitempty"`
	EmailVerified bool    `json:"email_verified"`
	Role          string  `json:"role"`
}

func toLoginFinishResponse(u domain.User) passkeyLoginFinishResponse {
	return passkeyLoginFinishResponse{
		User: &passkeyLoginFinishUser{
			ID:            u.ID,
			Email:         u.Email,
			DisplayName:   u.DisplayName,
			EmailVerified: u.EmailVerified,
			Role:          u.Role,
		},
	}
}

// decBlockStatus / decBlockMessage map a Block decision onto an HTTP
// response the same way the email-password, bearer and mfa login paths do,
// so a lockout 429 reads identically wherever a login is finished.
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

func (p *passkeyPlugin) handleLoginFinish(host plugin.PluginHost) func(context.Context, *passkeyLoginFinishInput) (*passkeyLoginFinishOutput, error) {
	return func(ctx context.Context, in *passkeyLoginFinishInput) (*passkeyLoginFinishOutput, error) {
		r, w, err := reqRespFromCtx(ctx)
		if err != nil {
			return nil, err
		}
		req := in.Body
		if req.ChallengeID == "" || len(req.Credential) == 0 {
			return nil, huma.Error400BadRequest("challenge_id and credential are required")
		}

		repoRef := host.Repo()

		ch, err := repoRef.ConsumeChallenge(ctx, loginChallengePrefix+req.ChallengeID)
		if err != nil || ch == nil {
			return nil, huma.Error400BadRequest("login challenge not found or expired")
		}
		var sess webauthn.SessionData
		if err := json.Unmarshal([]byte(ch.Value), &sess); err != nil {
			return nil, huma.Error500InternalServerError("unable to decode session")
		}

		parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(req.Credential))
		if err != nil {
			return nil, huma.Error400BadRequest("invalid assertion response: " + err.Error())
		}

		// Discoverable flow: the server only knows the user once the
		// authenticator returns a userHandle. Use FinishPasskeyLogin /
		// ValidatePasskeyLogin so we can look up the user by handle.
		var (
			matchedUser *domain.User
			discovered  = len(sess.UserID) == 0
		)
		handler := func(_, userHandle []byte) (webauthn.User, error) {
			u, err := repoRef.GetUserByID(ctx, string(userHandle))
			if err != nil {
				return nil, err
			}
			matchedUser = u
			creds, _, err := loadCredentialsForUser(ctx, repoRef, u.ID)
			if err != nil {
				return nil, err
			}
			return newPasskeyUser(u, creds), nil
		}

		var verified *webauthn.Credential
		if discovered {
			_, verified, err = p.wa.ValidatePasskeyLogin(handler, sess, parsed)
		} else {
			user, lookupErr := repoRef.GetUserByID(ctx, string(sess.UserID))
			if lookupErr != nil {
				return nil, huma.Error401Unauthorized("unknown user")
			}
			matchedUser = user
			creds, _, loadErr := loadCredentialsForUser(ctx, repoRef, user.ID)
			if loadErr != nil {
				return nil, huma.Error500InternalServerError("unable to load credentials")
			}
			verified, err = p.wa.ValidateLogin(newPasskeyUser(user, creds), sess, parsed)
		}
		if err != nil || verified == nil || matchedUser == nil {
			return nil, huma.Error401Unauthorized("passkey verification failed")
		}
		// WebAuthn L3 §7.2 step 24, the cloned-authenticator detector.
		// go-webauthn's Authenticator.UpdateCounter sets CloneWarning when the
		// asserted sign counter did not advance past the stored one, but it
		// returns NO error — the `err != nil` check above cannot see it, and
		// before this the string CloneWarning appeared nowhere in the plugin,
		// so a detected clone was handed a session anyway.
		//
		// Deliberately NOT our own counter comparison: UpdateCounter's guard is
		// `asserted <= stored && (asserted != 0 || stored != 0)`, which exempts
		// the always-zero case. That exemption is what keeps synced/platform
		// passkeys (iCloud Keychain et al., which never implement a counter)
		// working — a hand-rolled comparison would lock them all out.
		//
		// Refused before persistVerifiedCredential and completeLogin so the
		// clone writes nothing and emits no login.succeeded. The message is the
		// same generic string as a signature failure on purpose: telling the
		// caller "your counter is behind" is an oracle for whether they hold
		// the clone or the original.
		if verified.Authenticator.CloneWarning {
			return nil, huma.Error401Unauthorized("passkey verification failed")
		}
		// Refuse before persistVerifiedCredential so a deprovisioned account's
		// credential row is not written to either. completeLogin re-checks at
		// the choke point; this is the early-out, not the guarantee.
		if !matchedUser.CanAuthenticate(time.Now().UTC()) {
			return nil, huma.Error403Forbidden("account suspended")
		}

		// Refresh the stored credential record (sign-counter / flags update).
		if err := p.persistVerifiedCredential(ctx, repoRef, matchedUser.ID, verified); err != nil {
			return nil, huma.Error500InternalServerError("unable to update credential")
		}

		// Whether THIS ceremony verified the user (biometric/PIN) decides if the
		// login may be credited as second-factor-verified, so it must come from
		// this assertion's authenticator data. Not verified.Flags.UserVerified:
		// since go-webauthn v0.18 that is the credential RECORD's latched state
		// (CredentialFlags.Update keeps it from the stored record), so a
		// credential registered with UV would credit MFA to a later UV=0
		// assertion. The assertion has already been verified above, so its
		// flags are authentic.
		ceremonyUV := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
		return p.completeLogin(ctx, host, w, r, matchedUser, ceremonyUV)
	}
}

// loginMethod is the events.AuthEvent Method for a passkey assertion.
const loginMethod = "passkey"

// completeLogin runs the auth-event pipeline for a verified assertion and,
// only if the pipeline lets the login through, issues the session and sets
// the cookie.
//
// This is the half of /passkey/login/finish that does NOT need a real
// authenticator, split out so it is reachable from tests: go-webauthn ships
// no virtual authenticator, so an end-to-end assertion cannot be driven
// in-process.
//
// Two decisions are honoured here that used to be discarded:
//
//   - Block, on login.attempt as well as login.succeeded. lockout answers
//     Block on login.attempt only (its onSucceeded merely clears state), so
//     without the attempt event a locked account could still open a session
//     with its passkey.
//   - RequireMfa, when Config.SatisfiesMFA is explicitly false OR the
//     assertion did not perform user verification. Otherwise the
//     login.succeeded carries events.MetaMFAVerified, which says explicitly
//     that the passkey IS the second factor: mfa's gate stands down instead
//     of minting a challenge nobody would answer, and observers such as
//     lockout see a COMPLETED login and clear the failure counter. Silently
//     dropping a RequireMfa decision, as before, did neither.
//
// uvVerified carries the assertion's UV flag. The MetaMFAVerified marker is
// an assertion ABOUT THIS LOGIN — "a second factor was collected" — and it
// used to be stamped on Config.SatisfiesMFA alone, i.e. on a static config
// value, with nothing in the request ever consulted. A UV=0 assertion proves
// possession of the authenticator and nothing else, so crediting it as the
// second factor let a security key lifted from a drawer walk past its
// owner's enrolled TOTP.
func (p *passkeyPlugin) completeLogin(
	ctx context.Context,
	host plugin.PluginHost,
	w http.ResponseWriter,
	r *http.Request,
	user *domain.User,
	uvVerified bool,
) (*passkeyLoginFinishOutput, error) {
	// The lifecycle gate lives here, at the single choke point through which
	// every passkey session is minted, rather than at one call site. It runs
	// BEFORE the event pipeline on purpose: lockout's onSucceeded clears the
	// failure counter on login.succeeded, so emitting that for a deprovisioned
	// account would hand an attacker a counter reset.
	//
	// domain.User.CanAuthenticate is the library-wide invariant (#81); this
	// path previously checked only Banned, so a suspended (offboarded) or
	// staged account still received a 200, a Set-Cookie, a session row and a
	// body carrying its role. Distinct messages mirror /login.
	now := time.Now().UTC()
	if user.Banned {
		return nil, huma.Error403Forbidden("account suspended")
	}
	if user.SuspendedAt != nil {
		return nil, huma.Error403Forbidden("account is deactivated")
	}
	if user.Staged(now) {
		return nil, huma.Error403Forbidden("account is not active yet")
	}

	ip := middleware.RequestIP(r)
	method := loginMethod
	uid := user.ID
	em := user.Email

	if dec := plugin.EmitFailClosed(ctx, host, events.AuthEvent{
		Type:      events.EventLoginAttempt,
		UserID:    &uid,
		Email:     &em,
		IPAddress: ip,
		Method:    &method,
	}); dec.Kind == events.DecisionKindBlock {
		return nil, huma.NewError(decBlockStatus(dec), decBlockMessage(dec))
	}

	ev := events.AuthEvent{
		Type:      events.EventLoginSucceeded,
		UserID:    &uid,
		Email:     &em,
		IPAddress: ip,
		Method:    &method,
	}
	// Both halves are required: the operator must have opted in to "a passkey
	// is the second factor", AND this particular assertion must actually have
	// performed user verification. Note this is a CREDIT decision, not a
	// refusal — a UV=0 assertion is still a perfectly good FIRST factor, so
	// the login continues and the pipeline decides. For a user with no second
	// factor enrolled mfa's gate answers Continue and the session is issued
	// exactly as before; only a user who HAS a second factor gets stepped up,
	// which is the whole point.
	if p.cfg.satisfiesMFA() && uvVerified {
		ev.Metadata = events.MFACompleted()
	}
	dec := plugin.EmitFailClosed(ctx, host, ev)
	switch dec.Kind {
	case events.DecisionKindBlock:
		return nil, huma.NewError(decBlockStatus(dec), decBlockMessage(dec))
	case events.DecisionKindRequireMfa:
		// No session, no cookie — the login finishes at /mfa/verify.
		claimed, err := auth.ClaimedSince(ctx, host.Repo(), user)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to issue session")
		}
		if claimed {
			return nil, huma.Error401Unauthorized("passkey verification failed")
		}
		return &passkeyLoginFinishOutput{Body: passkeyLoginFinishResponse{
			RequireMfa:       true,
			PendingSessionID: dec.PendingSessionID,
		}}, nil
	}

	raw, _, err := auth.IssueSessionUnlessClaimed(ctx, host.Repo(), user, ip, requestUA(r), host.SessionTTL())
	if errors.Is(err, auth.ErrClaimedDuringSignIn) {
		return nil, huma.Error401Unauthorized("passkey verification failed")
	}
	if err != nil {
		return nil, huma.Error500InternalServerError("unable to issue session")
	}

	http.SetCookie(w, auth.SessionCookie(
		cookieOptionsFromHost(host, r, int(host.SessionTTL().Seconds())),
		raw,
	))
	return &passkeyLoginFinishOutput{Body: toLoginFinishResponse(*user)}, nil
}

// persistVerifiedCredential updates the stored credential JSON so the
// sign-counter and flag bits stay in sync, and bumps last_used_at.
func (p *passkeyPlugin) persistVerifiedCredential(ctx context.Context, r repo.Repository, userID string, c *webauthn.Credential) error {
	_, rows, err := loadCredentialsForUser(ctx, r, userID)
	if err != nil {
		return err
	}
	updated, err := json.Marshal(c)
	if err != nil {
		return err
	}
	for _, row := range rows {
		var existing webauthn.Credential
		if err := json.Unmarshal(row.Credential, &existing); err != nil {
			continue
		}
		if !bytes.Equal(existing.ID, c.ID) {
			continue
		}
		// Write the WHOLE post-assertion credential back, not just
		// last_used_at. This used to be `_ = updated` — the marshalled
		// credential was computed and then dropped on the floor — which froze
		// the stored sign counter at its REGISTRATION value forever. Every
		// future assertion was then graded against that stale value, so a
		// cloned authenticator replaying any counter above it always appeared
		// to "advance" and the CloneWarning check in handleLoginFinish could
		// never fire. The counter write and the clone refusal are one fix:
		// either alone is inert.
		//
		// UpdatePasskeyCredential writes last_used_at in the same statement,
		// so the existing bump is preserved.
		return r.UpdatePasskeyCredential(ctx, row.ID, updated, time.Now().UTC())
	}
	return nil
}

// --- /passkeys (list) ---------------------------------------------------

type passkeyJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	AAGUID     *string    `json:"aaguid,omitempty"`
	DeviceName *string    `json:"device_name,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// passkeyListResponse wraps GET /passkeys with pagination metadata so clients
// can adopt paging without a breaking change. (Prefixed to avoid colliding with
// other plugins' list types in huma's global schema registry.)
type passkeyListResponse struct {
	Items   []passkeyJSON `json:"items"`
	Total   int64         `json:"total"`
	Page    int           `json:"page"`
	PerPage int           `json:"per_page"`
}

// passkeyListOutput gives the list route a typed huma Output so the response
// schema auto-derives (the client generates a typed return instead of void).
type passkeyListOutput struct {
	Body passkeyListResponse
}

func (p *passkeyPlugin) handleList(host plugin.PluginHost) func(context.Context, *passkeyInput) (*passkeyListOutput, error) {
	return func(ctx context.Context, _ *passkeyInput) (*passkeyListOutput, error) {
		au, ok := middleware.AuthUserFromContext(ctx)
		if !ok || au == nil {
			return nil, huma.Error401Unauthorized("not authenticated")
		}
		// StashHTTPHuma is retained for the lenient paginationFromQuery (bad
		// ?page/?per_page degrade to defaults rather than 422); the response is
		// now a typed Output, so the writer is unused.
		r, _, err := reqRespFromCtx(ctx)
		if err != nil {
			return nil, err
		}
		rows, err := host.Repo().GetPasskeysByUserID(ctx, au.User.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError("unable to list passkeys")
		}
		page, perPage := paginationFromQuery(r)
		total := int64(len(rows))
		start := (page - 1) * perPage
		end := start + perPage
		if start > len(rows) {
			start = len(rows)
		}
		if end > len(rows) {
			end = len(rows)
		}
		page1 := rows[start:end]
		out := make([]passkeyJSON, len(page1))
		for i, row := range page1 {
			out[i] = passkeyJSON{
				ID:         row.ID,
				Name:       row.Name,
				AAGUID:     row.AAGUID,
				DeviceName: row.DeviceName,
				CreatedAt:  row.CreatedAt,
				LastUsedAt: row.LastUsedAt,
			}
		}
		return &passkeyListOutput{Body: passkeyListResponse{
			Items:   out,
			Total:   total,
			Page:    page,
			PerPage: perPage,
		}}, nil
	}
}

func paginationFromQuery(r *http.Request) (page, perPage int) {
	page = 1
	perPage = 50
	if v := r.URL.Query().Get("page"); v != "" {
		if n, err := parsePositiveInt(v); err == nil && n > 0 {
			page = n
		}
	}
	if v := r.URL.Query().Get("per_page"); v != "" {
		if n, err := parsePositiveInt(v); err == nil && n > 0 {
			if n > 200 {
				n = 200
			}
			perPage = n
		}
	}
	return page, perPage
}

func parsePositiveInt(s string) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errParseInt
		}
		n = n*10 + int(c-'0')
		if n > 1_000_000 {
			return 0, errParseInt
		}
	}
	return n, nil
}

var errParseInt = errors.New("parse int")

// --- /passkeys/{id} (delete) --------------------------------------------

// deleteInput carries the credential id path parameter. huma binds {id} from
// the route into ID; no body is consumed.
type deleteInput struct {
	ID string `path:"id" doc:"Passkey credential ID"`
}

func (p *passkeyPlugin) handleDelete(host plugin.PluginHost) func(context.Context, *deleteInput) (*emptyOutput, error) {
	return func(ctx context.Context, in *deleteInput) (*emptyOutput, error) {
		au, ok := middleware.AuthUserFromContext(ctx)
		if !ok || au == nil {
			return nil, huma.Error401Unauthorized("not authenticated")
		}
		id := in.ID
		if id == "" {
			return nil, huma.Error400BadRequest("missing id")
		}
		repoRef := host.Repo()

		row, err := repoRef.GetPasskeyByIDAndUser(ctx, id, au.User.ID)
		if err != nil {
			if errors.Is(err, yautherr.ErrNotFound) {
				return nil, huma.Error404NotFound("passkey not found")
			}
			return nil, huma.Error500InternalServerError("unable to look up passkey")
		}
		if err := repoRef.DeletePasskey(ctx, row.ID); err != nil {
			return nil, huma.Error500InternalServerError("unable to delete passkey")
		}
		return &emptyOutput{}, nil
	}
}

// --- helpers ------------------------------------------------------------

// uuidFromBytes formats a 16-byte AAGUID as a canonical RFC 4122 UUID
// string. AAGUIDs that aren't exactly 16 bytes are rendered as hex.
func uuidFromBytes(b []byte) string {
	if len(b) == 16 {
		var u [16]byte
		copy(u[:], b)
		return uuid.UUID(u).String()
	}
	return fmt.Sprintf("%x", b)
}

func requestUA(r *http.Request) *string {
	ua := r.UserAgent()
	if ua == "" {
		return nil
	}
	return &ua
}
