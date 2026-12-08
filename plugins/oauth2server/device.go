package oauth2server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

// User-code entry budgets. The per-IP one is the default for the operator's
// rate_limit.oauth_device_verify rule; the per-user one is fixed, and is what
// stops one account guessing from many addresses. A person approving their
// own device types one code, or two after a typo.
const (
	deviceVerifyPerIPMax     = 20
	deviceVerifyPerUserMax   = 10
	deviceVerifyPerUserReset = 10 * time.Minute
)

// Polling pace (RFC 8628 §3.5). A client polling too fast must add
// slowDownStep seconds to its interval for this and every later poll, up to
// maxPollInterval. A poll counts as too fast only when it beats the interval
// by more than pollJitter, so a client on a fixed ticker at exactly the
// interval is not slowed down when network delay bunches two requests.
const (
	slowDownStep    = 5
	maxPollInterval = 60
	pollJitter      = time.Second
)

// userCodeAlphabet is the unambiguous alphabet (no I/O/0/1, no
// vowels) used for the human-readable user_code in the device flow.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// deviceAuthResponse is the RFC 8628 device-authorization response.
type deviceAuthResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// handleDeviceAuth is POST /oauth2/device_authorization (RFC 8628 §3.1).
// Public clients may call this with no client authentication; the
// resulting (device_code, user_code) pair is stored pending approval.
func (p *oauth2Plugin) handleDeviceAuth(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeOAuthError(w, "invalid_request", err.Error())
			return
		}
		clientID := r.PostForm.Get("client_id")
		if clientID == "" {
			writeOAuthError(w, "invalid_request", "client_id is required")
			return
		}
		// Anonymous: a metadata document client is read from the store and
		// never fetched from here.
		client, err := p.lookupClient(r.Context(), host, clientID, lookupStored, "")
		if err != nil {
			var mde *metadataDocumentError
			switch {
			case errors.Is(err, yautherr.ErrNotFound):
				writeOAuthError(w, "invalid_client", "client not found")
			case errors.As(err, &mde):
				writeOAuthError(w, "invalid_client", mde.description)
			default:
				writeOAuthError(w, "server_error", "client lookup failed")
			}
			return
		}
		if client.BannedAt != nil {
			writeOAuthError(w, "invalid_client", "client is banned")
			return
		}
		// This endpoint takes no client authentication at all, so the
		// registration is the only thing that says a device flow is even
		// meant to exist for this client: without the check, any registered
		// client_id — a browser app, a federation client — could be used to
		// open a device authorization that a signed-in user is then asked to
		// approve.
		if !clientGrantAllowed(client, grantTypeDeviceCode) {
			writeOAuthError(w, "unauthorized_client", "client is not registered for the device_code grant")
			return
		}

		scopes := splitScopes(r.PostForm.Get("scope"))
		// Same self-asserted scope as /authorize had, and worse here: the
		// user approving a device never sees a scope list, they type a code.
		// Hold the request to the client's registration (RFC 6749 §3.3).
		if !clientScopesAllowed(client, scopes) {
			writeOAuthError(w, "invalid_scope", "requested scope exceeds the scopes registered for this client")
			return
		}

		rawDeviceCode, err := randomHex(32)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		userCode, err := generateUserCode()
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		now := time.Now().UTC()
		if err := host.Repo().CreateDeviceCode(r.Context(), domain.NewDeviceCode{
			ID:             uuid.NewString(),
			DeviceCodeHash: auth.HashToken(rawDeviceCode),
			UserCode:       userCode,
			ClientID:       client.ClientID,
			Scopes:         rawJSON(scopes),
			Status:         "pending",
			Interval:       p.cfg.DevicePollInterval,
			ExpiresAt:      now.Add(p.cfg.DeviceCodeTTL),
			CreatedAt:      now,
		}); err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}

		writeJSON(w, http.StatusOK, deviceAuthResponse{
			DeviceCode:      rawDeviceCode,
			UserCode:        userCode,
			VerificationURI: p.cfg.VerificationURI,
			ExpiresIn:       int(p.cfg.DeviceCodeTTL.Seconds()),
			Interval:        p.cfg.DevicePollInterval,
		})
	}
}

// deviceVerifyRequest is the body for POST /oauth2/device. Users
// type the user_code into a UI which submits this request behind a
// session cookie.
type deviceVerifyRequest struct {
	UserCode string `json:"user_code"`
}

// handleDeviceVerify is the user-facing POST /oauth2/device. The
// caller must be authenticated; we look up the pending device-code
// row by user_code, mark it approved, and link it to the user.
func (p *oauth2Plugin) handleDeviceVerify(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		au, _ := middleware.AuthUserFromContext(r.Context())
		if au == nil {
			writeOAuthError(w, "access_denied", "authentication required")
			return
		}
		var req deviceVerifyRequest
		r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeOAuthError(w, "invalid_request", err.Error())
			return
		}
		if req.UserCode == "" {
			writeOAuthError(w, "invalid_request", "user_code is required")
			return
		}
		if allowed, retryAfter := allowUserCodeEntry(r.Context(), host, au.User.ID); !allowed {
			middleware.WriteRateLimited(w, deviceVerifyPerUserMax, retryAfter)
			return
		}
		dc, err := host.Repo().GetDeviceCodeByUserCodePending(r.Context(), normalizeUserCode(req.UserCode))
		if err != nil {
			if errors.Is(err, yautherr.ErrNotFound) {
				writeOAuthError(w, "invalid_request", "user_code not found or already used")
				return
			}
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		if !dc.ExpiresAt.After(time.Now().UTC()) {
			writeOAuthError(w, "invalid_request", "user_code expired")
			return
		}

		// The approval leg never loaded the client at all: it went user_code →
		// expiry → approved. Everything the client row says about who may use
		// it was therefore enforced on /authorize and nowhere else, and the
		// device flow was a documented side door round it. A user refused at
		// /oauth/authorize with access_denied could take the same client_id
		// through /oauth/device/code (no client authentication required) and
		// this endpoint, and walk away with an access_token plus an id_token
		// carrying the groups claim for an application they are explicitly not
		// assigned to. The predicates below are byte-identical to
		// handleAuthorize's, because "which humans may use this client" must
		// not depend on which leg of which flow they came in on.
		client, cerr := host.Repo().GetOAuth2ClientByClientID(r.Context(), dc.ClientID)
		if cerr != nil {
			if errors.Is(cerr, yautherr.ErrNotFound) {
				// Leave the row pending: a client deleted mid-flow is a bad
				// request, not a server fault, and nothing should be approved.
				writeOAuthError(w, "invalid_request", "client not found")
				return
			}
			writeOAuthError(w, "server_error", cerr.Error())
			return
		}
		if client.BannedAt != nil {
			writeOAuthError(w, "access_denied", "client is banned")
			return
		}
		// Application group assignment gate (Okta-style), matching
		// handleAuthorize. Note this is only reached for clients that opt in;
		// a client without EnforceGroupAssignment is completely unaffected.
		if client.EnforceGroupAssignment {
			allowed, aerr := host.Repo().UserInAssignedGroup(r.Context(), dc.ClientID, au.User.ID)
			if aerr != nil {
				writeOAuthError(w, "server_error", "group assignment check failed")
				return
			}
			if !allowed {
				writeOAuthError(w, "access_denied", "user is not assigned to this application")
				return
			}
		}

		uid := au.User.ID
		if err := host.Repo().UpdateDeviceCodeStatus(r.Context(), dc.ID, "approved", &uid); err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		// Record the grant. The device path wrote no Consent row, and
		// backchannel_logout.go finds the clients to notify by fanning out
		// over ListConsentsByUserID — so a device session was structurally
		// invisible to the ban/suspend logout fan-out and survived it. Best
		// effort: the device has already been approved above, and failing the
		// approval because the bookkeeping write failed would strand the user
		// with a code that can never be approved again.
		scopes := decodeScopes(dc.Scopes)
		if perr := persistConsent(r.Context(), host, uid, dc.ClientID, scopes); perr != nil {
			host.Logger().Warn("device approval: consent not recorded",
				"client_id", dc.ClientID, "error", perr)
		}

		// client_name and scopes are additive: RFC 8628 §5.4 wants the user to
		// see what they are approving, and the response was previously bare
		// enough that a UI could not show it. Existing callers read only
		// "status", which is unchanged.
		clientName := client.ClientID
		if client.ClientName != nil && *client.ClientName != "" {
			clientName = *client.ClientName
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "approved",
			"client_name": clientName,
			"scopes":      scopes,
		})
	}
}

// grantDeviceCode handles grant_type=urn:ietf:params:oauth:grant-type:
// device_code. Status transitions: pending → authorization_pending,
// approved → mint tokens (and mark consumed).
func (p *oauth2Plugin) grantDeviceCode(host plugin.PluginHost, w http.ResponseWriter, r *http.Request, f *tokenForm) {
	if f.DeviceCode == "" {
		writeOAuthError(w, "invalid_request", "device_code is required")
		return
	}
	client, err := p.authenticateClient(r.Context(), host, f, false)
	if err != nil {
		writeOAuthError(w, err.code, err.desc)
		return
	}
	// Registration ceiling, checked before the device-code row is read so a
	// client that is not registered for this grant cannot use the endpoint to
	// probe device_code values.
	if !clientGrantAllowed(client, grantTypeDeviceCode) {
		writeOAuthError(w, "unauthorized_client", "client is not registered for the device_code grant")
		return
	}

	dc, err2 := host.Repo().GetDeviceCodeByDeviceCodeHash(r.Context(), auth.HashToken(f.DeviceCode))
	if err2 != nil {
		if errors.Is(err2, yautherr.ErrNotFound) {
			writeOAuthError(w, "invalid_grant", "device_code not recognised")
			return
		}
		writeOAuthError(w, "server_error", "unable to load device_code")
		return
	}
	if dc.ClientID != client.ClientID {
		writeOAuthError(w, "invalid_grant", "client_id mismatch")
		return
	}
	if !dc.ExpiresAt.After(time.Now().UTC()) {
		writeOAuthError(w, "expired_token", "device_code expired")
		return
	}
	switch dc.Status {
	case "pending":
		now := time.Now().UTC()
		_ = host.Repo().UpdateDeviceCodeLastPolled(r.Context(), dc.ID, now)
		if polledTooSoon(dc, now) {
			if dc.Interval < maxPollInterval {
				_ = host.Repo().UpdateDeviceCodeInterval(r.Context(), dc.ID, min(dc.Interval+slowDownStep, maxPollInterval))
			}
			writeOAuthError(w, "slow_down", "polling faster than the interval; wait longer between requests")
			return
		}
		writeOAuthError(w, "authorization_pending", "user has not yet approved the device")
		return
	case "denied":
		writeOAuthError(w, "access_denied", "user denied the device")
		return
	case "consumed":
		writeOAuthError(w, "invalid_grant", "device_code already consumed")
		return
	case "approved":
		// fall through.
	default:
		writeOAuthError(w, "invalid_grant", "unexpected device_code state")
		return
	}
	if dc.UserID == nil {
		writeOAuthError(w, "server_error", "approved device_code has no user")
		return
	}
	user, err2 := host.Repo().GetUserByID(r.Context(), *dc.UserID)
	if err2 != nil {
		writeOAuthError(w, "invalid_grant", "user not found")
		return
	}
	// Banned, suspended (offboarded) or staged — the device flow's approval
	// may be minutes or hours old, so the account state is re-checked at
	// redemption, not just at approval.
	if !user.CanAuthenticate(time.Now().UTC()) {
		writeOAuthError(w, "invalid_grant", "user is not permitted to authenticate")
		return
	}
	// The row records when the device asked, not when it was approved, so a
	// flow started before the account was claimed by its mailbox owner is
	// refused whoever approved it: the approval may have come from the
	// registrant's session. The owner starts the flow again.
	if user.PredatesClaim(dc.CreatedAt) {
		writeOAuthError(w, "invalid_grant", "device authorization is no longer valid")
		return
	}
	// An admin may have removed one of the approved scopes from the client's
	// registration since the device code was opened. Like the claim check, this
	// refuses before the compare-and-swap below, so a refused code is never
	// marked consumed.
	scopes := decodeScopes(dc.Scopes)
	if !clientScopesAllowed(client, scopes) {
		writeOAuthError(w, "invalid_grant", "device code carries a scope no longer registered for this client")
		return
	}
	if err2 := host.Repo().UpdateDeviceCodeStatus(r.Context(), dc.ID, "consumed", dc.UserID); err2 != nil {
		// The status update is a compare-and-swap: ErrNotFound means a
		// concurrent poll already redeemed (or the code vanished). That is
		// the client's grant being spent, not a server fault (RFC 8628 §3.5).
		if errors.Is(err2, yautherr.ErrNotFound) {
			writeOAuthError(w, "invalid_grant", "device_code already used")
			return
		}
		writeOAuthError(w, "server_error", "unable to redeem device_code")
		return
	}

	resp, err3 := p.mintTokens(r.Context(), host, client, user, scopes, nil, dc.ID)
	if errors.Is(err3, auth.ErrClaimedDuringSignIn) {
		writeOAuthError(w, "invalid_grant", "device authorization is no longer valid")
		return
	}
	if err3 != nil {
		writeOAuthError(w, "server_error", "unable to issue tokens")
		return
	}
	recordClientUse(r.Context(), host, client)
	writeJSON(w, http.StatusOK, resp)
}

// polledTooSoon reports whether this poll came sooner than the device code's
// interval after the previous one, less pollJitter.
func polledTooSoon(dc *domain.DeviceCode, now time.Time) bool {
	if dc.LastPolledAt == nil {
		return false
	}
	return now.Sub(*dc.LastPolledAt) < time.Duration(dc.Interval)*time.Second-pollJitter
}

// allowUserCodeEntry spends one of the user's user-code entries and, when the
// budget is spent, says how long until it refills. It fails open on a
// rate-limit backend error, as middleware.RateLimit does.
func allowUserCodeEntry(ctx context.Context, host plugin.PluginHost, userID string) (bool, time.Duration) {
	res, err := host.Repo().CheckRateLimit(ctx, string(plugin.RateLimitOAuthDeviceVerify)+":user:"+userID, deviceVerifyPerUserMax, deviceVerifyPerUserReset)
	if err != nil {
		return true, 0
	}
	return res.Allowed, res.RetryAfter
}

// normalizeUserCode accepts the spellings a human actually types: lowercase
// (a phone keyboard), with or without the display hyphen, and surrounding
// whitespace. The stored form is uppercase "XXXX-XXXX". Without this, a
// correct code typed in lowercase was rejected and still consumed one of the
// 10 anti-guessing attempts.
func normalizeUserCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(s)) {
		if r == '-' || r == ' ' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	v := b.String()
	if len(v) == 8 {
		return v[:4] + "-" + v[4:]
	}
	return v
}

// generateUserCode returns an 8-character user_code drawn from the
// unambiguous alphabet, formatted as "XXXX-XXXX" for readability.
func generateUserCode() (string, error) {
	const n = 8
	out := make([]byte, n)
	max := big.NewInt(int64(len(userCodeAlphabet)))
	for i := 0; i < n; i++ {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = userCodeAlphabet[v.Int64()]
	}
	return string(out[:4]) + "-" + string(out[4:]), nil
}
