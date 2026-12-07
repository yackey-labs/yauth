package oauth2server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/plugins/oidc"
	"github.com/yackey-labs/yauth/yautherr"
)

// pendingRequest is a /authorize request that is waiting for user
// consent. We hold these in-memory keyed by request_id; the matching
// /consent POST consumes the entry to mint the authorization code.
type pendingRequest struct {
	UserID              string
	ClientID            string
	RedirectURI         string
	Scopes              []string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	CSRFToken           string
	CreatedAt           time.Time
}

// pendingTTL bounds how long a pending /authorize entry survives before
// /consent must consume it.
const pendingTTL = 10 * time.Minute

// consentPayload is the body returned by GET /oauth2/authorize when the
// user has not previously granted consent for these scopes (or
// ConsentRequired is true). The caller's UI prompts the user; the
// signed request_id and csrf_token are echoed back in POST /consent.
type consentPayload struct {
	Client    consentClient `json:"client"`
	User      consentUser   `json:"user"`
	Scopes    []string      `json:"scopes"`
	CSRFToken string        `json:"csrf_token"`
	RequestID string        `json:"request_id"`
}

// consentUser is who is signed in and about to grant access, so a consent
// screen can say whose account the app will reach.
type consentUser struct {
	ID          string  `json:"id"`
	Email       string  `json:"email"`
	DisplayName *string `json:"display_name,omitempty"`
}

type consentClient struct {
	ID   string  `json:"id"`
	Name *string `json:"name,omitempty"`
	// LogoURI is the client's logo, sent only when an administrator or a
	// trusted software statement vouched for it.
	LogoURI *string `json:"logo_uri,omitempty"`
	// Source is "registered" for a client an administrator created,
	// "dynamic_registration" for one created through POST /oauth/register or
	// a federation handshake, and "metadata_document" for one that publishes
	// its own metadata at its client_id URL. A consent screen marks the last
	// as self-published: nobody on this server vetted its name.
	Source string `json:"source"`
	// Host is the host a metadata document client is published from (its
	// client_id URL's host), which a consent screen shows beside the name.
	Host string `json:"host,omitempty"`
	// RedirectHost is the host the browser will be sent to with the code.
	RedirectHost string `json:"redirect_host,omitempty"`
	// LoopbackRedirect is true when this request sends the code to
	// localhost. Any program on the user's machine can listen there, so a
	// consent screen should warn that the name cannot be verified.
	LoopbackRedirect bool `json:"loopback_redirect,omitempty"`
}

// newConsentClient describes client for the consent screen.
func newConsentClient(client *domain.OAuth2Client, redirectURI string) consentClient {
	cc := consentClient{
		ID:     client.ClientID,
		Name:   client.ClientName,
		Source: clientSource(client),
	}
	if client.LaunchMetadataVetted {
		cc.LogoURI = client.LogoURI
	}
	if client.ClientIDMetadataDocument {
		cc.Host = clientIDHost(client.ClientID)
	}
	if u, err := url.Parse(redirectURI); err == nil {
		cc.RedirectHost = u.Host
		cc.LoopbackRedirect = namesThisMachine(u.Hostname())
	}
	return cc
}

// namesThisMachine reports whether host is the user's own machine: any
// loopback address (all of 127.0.0.0/8, ::1 and their IPv4-mapped forms), the
// unspecified addresses 0.0.0.0 and ::, which browsers send to this machine,
// or localhost and its subdomains, in any case. It only decides the consent
// warning; isLoopbackHost decides what redirects are allowed.
func namesThisMachine(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// authorizeRedirect is returned alongside the consent payload when the
// authorization code is minted directly (existing consent / not
// ConsentRequired). The caller redirects the user-agent.
type authorizeRedirect struct {
	RedirectURL string `json:"redirect_url"`
}

// handleAuthorize is GET /oauth2/authorize. It validates the request
// parameters against the registered client, finds (or asks for)
// consent for the requested scopes, and either mints an authorization
// code immediately or returns a consent payload.
func (p *oauth2Plugin) handleAuthorize(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		au, _ := middleware.AuthUserFromContext(r.Context())
		if au == nil {
			writeOAuthError(w, "access_denied", "authentication required")
			return
		}
		q := r.URL.Query()
		if rt := q.Get("response_type"); rt != "code" {
			writeOAuthError(w, "unsupported_response_type", "only response_type=code is supported")
			return
		}
		clientID := q.Get("client_id")
		redirectURI := q.Get("redirect_uri")
		challenge := q.Get("code_challenge")
		method := q.Get("code_challenge_method")
		state := q.Get("state")
		nonce := q.Get("nonce")
		scopes := splitScopes(q.Get("scope"))

		if reason := missingParams(
			reqParam{"client_id", clientID},
			reqParam{"redirect_uri", redirectURI},
			reqParam{"code_challenge", challenge},
		); reason != "" {
			writeOAuthError(w, "invalid_request", reason)
			return
		}
		if method == "" {
			method = "S256"
		}
		if method != "S256" {
			writeOAuthError(w, "invalid_request", "only S256 code_challenge_method is supported")
			return
		}
		if !validPKCEChallenge(challenge) {
			writeOAuthError(w, "invalid_request", "code_challenge must be 43 base64url characters")
			return
		}

		client, err := p.lookupClient(r.Context(), host, clientID, lookupMayCreate, au.User.ID)
		if err != nil {
			var mde *metadataDocumentError
			switch {
			case errors.Is(err, yautherr.ErrNotFound):
				writeOAuthError(w, "invalid_request", "client not found")
			case errors.As(err, &mde) && mde.transient:
				// §6.1: never send the browser to a client whose document
				// could not be read. 503, not 401: a consent UI treats 401
				// as "sign in".
				writeJSON(w, http.StatusServiceUnavailable, oauthError{Error: "temporarily_unavailable", ErrorDescription: mde.description})
			case errors.As(err, &mde):
				writeJSON(w, http.StatusBadRequest, oauthError{Error: "invalid_client", ErrorDescription: mde.description})
			default:
				writeOAuthError(w, "server_error", "client lookup failed")
			}
			return
		}
		if client.BannedAt != nil {
			writeOAuthError(w, "access_denied", "client is banned")
			return
		}
		// The authorize endpoint must apply the same grant ceiling as the
		// token endpoint. Without it a device-only client was issued a code
		// (and a consent row) for a flow it can never redeem.
		if !clientGrantAllowed(client, grantTypeAuthorizationCode) {
			writeOAuthError(w, "unauthorized_client", "client is not registered for the authorization_code grant")
			return
		}
		if !redirectURIAllowed(client, redirectURI) {
			writeOAuthError(w, "invalid_request", "redirect_uri is not registered")
			return
		}
		// Scope was self-asserted from the very start of the flow: nothing
		// compared it against the client's registration, so the only bound on
		// what a client could ask for — and then carry through consent, the
		// authorization code and every later refresh — was whatever the first
		// consent prompt happened to show the user. RFC 6749 §3.3 lets the AS
		// refuse a scope the client is not registered for.
		if !clientScopesAllowed(client, scopes) {
			writeOAuthError(w, "invalid_scope", "requested scope exceeds the scopes registered for this client")
			return
		}

		// Application group assignment gate (Okta-style). When the client
		// enforces it, only members of an assigned group may proceed.
		if client.EnforceGroupAssignment {
			allowed, err := host.Repo().UserInAssignedGroup(r.Context(), clientID, au.User.ID)
			if err != nil {
				writeOAuthError(w, "server_error", "group assignment check failed")
				return
			}
			if !allowed {
				writeOAuthError(w, "access_denied", "user is not assigned to this application")
				return
			}
		}

		// Existing consent? If found and ConsentRequired is false, mint
		// a code immediately and return the redirect URL.
		if !p.cfg.ConsentRequired {
			existing, err := host.Repo().GetConsentByUserAndClient(r.Context(), au.User.ID, clientID)
			if err == nil && existing != nil && consentCovers(decodeScopes(existing.Scopes), scopes) {
				code, redirect, err := p.mintAuthCode(r.Context(), host, au.User.ID, client, redirectURI, scopes, challenge, method, nonce, state)
				if err != nil {
					writeOAuthError(w, "server_error", err.Error())
					return
				}
				_ = code
				writeJSON(w, http.StatusOK, authorizeRedirect{RedirectURL: redirect})
				return
			}
		}

		// Otherwise return a consent payload.
		reqID := uuid.NewString()
		csrfRaw, err := randomHex(16)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		p.pendingMu.Lock()
		// Opportunistic cleanup: drop expired entries.
		now := time.Now().UTC()
		for k, v := range p.pending {
			if now.Sub(v.CreatedAt) > pendingTTL {
				delete(p.pending, k)
			}
		}
		p.pending[reqID] = &pendingRequest{
			UserID:              au.User.ID,
			ClientID:            clientID,
			RedirectURI:         redirectURI,
			Scopes:              scopes,
			State:               state,
			CodeChallenge:       challenge,
			CodeChallengeMethod: method,
			Nonce:               nonce,
			CSRFToken:           csrfRaw,
			CreatedAt:           now,
		}
		p.pendingMu.Unlock()

		writeJSON(w, http.StatusOK, consentPayload{
			Client:    newConsentClient(client, redirectURI),
			User:      consentUser{ID: au.User.ID, Email: au.User.Email, DisplayName: au.User.DisplayName},
			Scopes:    scopes,
			CSRFToken: csrfRaw,
			RequestID: reqID,
		})
	}
}

// consentRequest is the body for POST /oauth2/consent. It is a native huma
// typed Body (additionalProperties:false → 422 on unknown/malformed JSON).
type consentRequest struct {
	// All fields are omitempty so huma treats them as optional: the original
	// handler accepted any/missing values and validated by hand (request_id
	// not found / csrf mismatch / user mismatch → 400 business errors).
	// Marking any required would turn those 400s into a parse-time 422.
	RequestID string   `json:"request_id,omitempty"`
	CSRFToken string   `json:"csrf_token,omitempty"`
	Approved  bool     `json:"approved,omitempty"`
	_         struct{} `json:"-" additionalProperties:"false"`
}

// consentInput is the native huma request wrapper for POST /oauth2/consent.
type consentInput struct {
	Body consentRequest
}

// consentOutput wraps authorizeRedirect — the {redirect_url} body the console
// SPA reads and follows (this is the /oauth2/consent console route, NOT the
// RFC 302 redirect of /oauth/authorize).
type consentOutput struct {
	Body authorizeRedirect
}

// handleConsent finalizes a pending /authorize request. On approval it
// persists Consent (so future requests skip the prompt) and mints the
// authorization code; on denial it builds an access_denied redirect.
//
// Native huma handler: typed Body (additionalProperties:false → 422 on
// unknown/malformed JSON). Business errors map to problem+json keeping their
// legacy status (access_denied/invalid_request → 400, server_error → 500).
// Approve and deny return a 200 {redirect_url} body for the SPA to follow,
// except when the prompt can no longer be answered safely: an unknown,
// expired or mismatched request, a client that is gone or banned, or a
// registration that no longer covers the prompt's redirect_uri and scopes.
// Those get an error and no redirect, whichever answer the user gave.
func (p *oauth2Plugin) handleConsent(host plugin.PluginHost) func(context.Context, *consentInput) (*consentOutput, error) {
	return func(ctx context.Context, in *consentInput) (*consentOutput, error) {
		au, _ := middleware.AuthUserFromContext(ctx)
		if au == nil {
			return nil, huma.Error400BadRequest("authentication required")
		}
		req := in.Body

		p.pendingMu.Lock()
		pending, ok := p.pending[req.RequestID]
		if ok {
			delete(p.pending, req.RequestID)
		}
		p.pendingMu.Unlock()

		if !ok || pending == nil {
			return nil, huma.Error400BadRequest("request_id not found or expired")
		}
		if !constantTimeStringEq(pending.CSRFToken, req.CSRFToken) {
			return nil, huma.Error400BadRequest("csrf token mismatch")
		}
		if pending.UserID != au.User.ID {
			return nil, huma.Error400BadRequest("user mismatch")
		}

		client, err := p.lookupClient(ctx, host, pending.ClientID, lookupStored, au.User.ID)
		var mde *metadataDocumentError
		switch {
		case errors.Is(err, yautherr.ErrNotFound), errors.As(err, &mde):
			return nil, huma.Error400BadRequest("client not found")
		case err != nil:
			return nil, huma.Error500InternalServerError("client lookup failed")
		}
		// The prompt may have sat open while an admin banned the client or
		// removed the user from its assigned group; /authorize's answer is
		// stale by then, so both are asked again before a code exists or the
		// browser is sent back with a denial. A
		// banned client gets no redirect at all, as at /authorize: the
		// browser is not sent anywhere the client controls.
		if client.BannedAt != nil {
			return nil, huma.Error400BadRequest("client is banned")
		}
		// The client's redirect URIs or scopes may have changed too (an admin
		// edit, a re-fetched metadata document). Either answer would send the
		// browser to the prompt's redirect_uri, so a prompt the registration no
		// longer covers gets neither a code nor a denial redirect.
		if !redirectURIAllowed(client, pending.RedirectURI) {
			return nil, huma.Error400BadRequest("redirect_uri is no longer registered for this client")
		}
		if !clientScopesAllowed(client, pending.Scopes) {
			return nil, huma.Error400BadRequest("requested scope is no longer registered for this client")
		}
		if !req.Approved {
			redirect := p.buildErrorRedirect(pending.RedirectURI, "access_denied", "user denied consent", pending.State)
			return &consentOutput{Body: authorizeRedirect{RedirectURL: redirect}}, nil
		}
		if client.EnforceGroupAssignment {
			allowed, gerr := host.Repo().UserInAssignedGroup(ctx, client.ClientID, au.User.ID)
			if gerr != nil {
				return nil, huma.Error500InternalServerError("group assignment check failed")
			}
			if !allowed {
				redirect := p.buildErrorRedirect(pending.RedirectURI, "access_denied", "user is not assigned to this application", pending.State)
				return &consentOutput{Body: authorizeRedirect{RedirectURL: redirect}}, nil
			}
		}

		// Persist consent so subsequent /authorize calls skip the prompt.
		_ = persistConsent(ctx, host, au.User.ID, pending.ClientID, pending.Scopes)

		_, redirect, err := p.mintAuthCode(ctx, host, au.User.ID, client, pending.RedirectURI, pending.Scopes, pending.CodeChallenge, pending.CodeChallengeMethod, pending.Nonce, pending.State)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &consentOutput{Body: authorizeRedirect{RedirectURL: redirect}}, nil
	}
}

// mintAuthCode generates a single-use authorization code, persists it,
// and returns the raw code and a redirect URL with code, state and iss
// appended.
func (p *oauth2Plugin) mintAuthCode(
	ctx context.Context,
	host plugin.PluginHost,
	userID string,
	client *domain.OAuth2Client,
	redirectURI string,
	scopes []string,
	challenge, method, nonce, state string,
) (string, string, error) {
	rawCode, err := randomHex(32)
	if err != nil {
		return "", "", err
	}
	codeHash := auth.HashToken(rawCode)
	now := time.Now().UTC()

	var noncePtr *string
	if nonce != "" {
		noncePtr = &nonce
	}

	id := uuid.NewString()
	if err := host.Repo().CreateAuthorizationCode(ctx, domain.NewAuthorizationCode{
		ID:                  id,
		CodeHash:            codeHash,
		ClientID:            client.ClientID,
		UserID:              userID,
		Scopes:              rawJSON(scopes),
		RedirectURI:         redirectURI,
		CodeChallenge:       challenge,
		CodeChallengeMethod: method,
		ExpiresAt:           now.Add(p.cfg.AuthCodeTTL),
		Used:                false,
		Nonce:               noncePtr,
		CreatedAt:           now,
	}); err != nil {
		return "", "", err
	}
	if noncePtr != nil {
		// Record the nonce hash for audit and backend conformance. OIDC
		// Core makes nonce single-use a CLIENT-side check; this server
		// does not reject a duplicate at id_token mint time (the earlier
		// comment claiming the unique constraint did so was false). The
		// error is swallowed because a storage failure must not block
		// code issuance.
		_ = oidc.RecordNonce(ctx, host.Repo(), *noncePtr, id)
	}

	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	q.Set("code", rawCode)
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", p.cfg.Issuer)
	u.RawQuery = q.Encode()
	return rawCode, u.String(), nil
}

// buildErrorRedirect constructs an RFC 6749 §4.1.2.1 error redirect URL.
// Like a success response it names the issuer (RFC 9207), so a client talking
// to several authorization servers can tell which one is answering and a
// mix-up attack cannot pass one server's response off as another's.
func (p *oauth2Plugin) buildErrorRedirect(redirectURI, code, desc, state string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return redirectURI
	}
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", p.cfg.Issuer)
	u.RawQuery = q.Encode()
	return u.String()
}

// redirectURIAllowed reports whether candidate is in the registered
// redirect_uris of client. For a metadata document client, a loopback redirect
// may differ from the listed one in its port alone (§4.2 of the draft).
//
// A registered row is not enough on its own: the scheme policy reached the
// admin-create, admin-patch and federate-approve write paths only in this
// commit, so rows already carrying a `javascript:`/`data:` target exist in
// live databases and exact-string equality would keep honouring them forever.
// Refusing them here retires them without a migration or a sweep. The check is
// deliberately only the script-execution schemes — see
// hasDangerousRedirectScheme for why the rest of the policy is write-side only.
func redirectURIAllowed(c *domain.OAuth2Client, candidate string) bool {
	if hasDangerousRedirectScheme(candidate) {
		return false
	}
	registered := decodeScopes(c.RedirectURIs)
	for _, r := range registered {
		if r == candidate {
			return true
		}
		if c.ClientIDMetadataDocument && loopbackRedirectMatches(r, candidate) {
			return true
		}
	}
	return false
}

// clientScopesAllowed reports whether every requested scope is one the client
// is registered for.
//
// A client that registers NO scopes is treated as unconstrained rather than as
// "may request nothing". Scope registration is optional throughout this
// package — dynamic registration omits it whenever the client sends no
// `scope`, and the admin create endpoint accepts an empty list — so reading an
// empty registration as a zero ceiling would refuse every such client outright
// on upgrade. The registration is a ceiling for clients that declare one; the
// per-token grant recorded on the refresh row (see grantedScopes) is the check
// that binds unconditionally.
func clientScopesAllowed(c *domain.OAuth2Client, requested []string) bool {
	registered := decodeScopes(c.Scopes)
	if len(registered) == 0 {
		return true
	}
	return consentCovers(registered, requested)
}

// Grant type identifiers used by the registration check below and by the
// /token dispatcher.
const (
	grantTypeAuthorizationCode = "authorization_code"
	grantTypeRefreshToken      = "refresh_token"
	grantTypeClientCredentials = "client_credentials"
	grantTypeDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
)

// clientGrantAllowed reports whether the client is registered for the grant it
// is asking to use.
//
// grant_types used to be decorative: it is written by the admin create
// endpoint, by dynamic registration and by the federation handshake, read back
// only for display, and advertised statically in the RFC 8414 metadata
// document — but the /token dispatcher switches on the grant the CALLER named
// and authenticateClient takes no grant argument. So a confidential client
// registered for authorization_code only (which is what DCR stores by default,
// and what the guided federation handshake writes) could POST
// grant_type=client_credentials and mint itself a token whose sub is its own
// client_id. Combined with the void scope ceiling on that grant it was a real
// escalation; on its own it is registration integrity. RFC 6749 §4.1.3 makes
// unauthorized_client the response for exactly this.
//
// Two deliberate softenings, both about not locking out clients that predate
// the check:
//
//   - An EMPTY or absent registration is unconstrained, not
//     {authorization_code, refresh_token}. client_admin.go stores rawJSON(nil)
//     — literal "null" — whenever the console omits grant_types, so reading
//     empty as a default set would 400 every admin-provisioned M2M client on
//     upgrade. This mirrors the stance clientScopesAllowed already documents
//     for scopes, and still closes the hole for every client that DID declare
//     a list.
//   - A non-empty registration naming authorization_code or device_code
//     implicitly permits refresh_token. Both of those grants unconditionally
//     mint and persist a refresh token (mintTokensWithFamily), so holding a
//     client to a literal reading would hand it a credential it is then
//     refused when redeeming — which signs out every DCR-registered client at
//     its first rotation, since dcr.go defaults grant_types to
//     ["authorization_code"] alone.
func clientGrantAllowed(c *domain.OAuth2Client, grant string) bool {
	registered := decodeScopes(c.GrantTypes)
	if len(registered) == 0 {
		return true
	}
	for _, g := range registered {
		if g == grant {
			return true
		}
		if grant == grantTypeRefreshToken &&
			(g == grantTypeAuthorizationCode || g == grantTypeDeviceCode) {
			return true
		}
	}
	return false
}

// consentCovers reports whether the previously stored scopes cover all
// the scopes the new request asks for. Empty requested → covered.
func consentCovers(stored, requested []string) bool {
	if len(requested) == 0 {
		return true
	}
	set := map[string]struct{}{}
	for _, s := range stored {
		set[s] = struct{}{}
	}
	for _, r := range requested {
		if _, ok := set[r]; !ok {
			return false
		}
	}
	return true
}

// persistConsent writes (or updates) the Consent row for the
// (user_id, client_id) pair. If the existing row already covers the
// new scopes byte-for-byte, no work is done.
func persistConsent(ctx context.Context, host plugin.PluginHost, userID, clientID string, scopes []string) error {
	r := host.Repo()
	existing, err := r.GetConsentByUserAndClient(ctx, userID, clientID)
	if err == nil && existing != nil {
		oldScopes := decodeScopes(existing.Scopes)
		sort.Strings(oldScopes)
		newScopes := append([]string(nil), scopes...)
		sort.Strings(newScopes)
		if reflect.DeepEqual(oldScopes, newScopes) {
			return nil
		}
		return r.UpdateConsentScopes(ctx, existing.ID, rawJSON(scopes))
	}
	return r.CreateConsent(ctx, domain.NewConsent{
		ID:        uuid.NewString(),
		UserID:    userID,
		ClientID:  clientID,
		Scopes:    rawJSON(scopes),
		CreatedAt: time.Now().UTC(),
	})
}
