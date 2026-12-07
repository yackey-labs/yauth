package oauth2server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/middleware"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

// clientJSON is the on-the-wire representation of an OAuth2Client (no
// secret hash). The CreateClient response wraps this with a one-time
// client_secret field.
type clientJSON struct {
	ID                      string    `json:"id"`
	ClientID                string    `json:"client_id"`
	Name                    *string   `json:"name,omitempty"`
	RedirectURIs            []string  `json:"redirect_uris"`
	GrantTypes              []string  `json:"grant_types"`
	Scopes                  []string  `json:"scopes"`
	IsPublic                bool      `json:"is_public"`
	TokenEndpointAuthMethod *string   `json:"token_endpoint_auth_method,omitempty"`
	JWKSURI                 *string   `json:"jwks_uri,omitempty"`
	HasPublicKey            bool      `json:"has_public_key"`
	Banned                  bool      `json:"banned"`
	BannedReason            *string   `json:"banned_reason,omitempty"`
	EnforceGroupAssignment  bool      `json:"enforce_group_assignment"`
	CreatedAt               time.Time `json:"created_at"`

	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris"`
	BackchannelLogoutURI             *string  `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required"`

	// App-launcher metadata (OIDC / RFC 7591). All optional.
	InitiateLoginURI *string `json:"initiate_login_uri,omitempty"`
	ClientURI        *string `json:"client_uri,omitempty"`
	LogoURI          *string `json:"logo_uri,omitempty"`

	// Source says how the client came to exist: "registered" (the admin
	// API), "dynamic_registration" (POST /oauth/register, anonymous, by an
	// admin or backed by a trusted software statement, or a federation
	// handshake) or "metadata_document" (its client_id is a URL serving its
	// own metadata). A metadata document client's name, redirect URIs,
	// grants, scopes and keys come from that document and cannot be edited
	// here.
	Source string `json:"source" enum:"registered,dynamic_registration,metadata_document"`
	// LastUsedAt is roughly when the client last obtained a token, by any
	// grant; it is recorded at most once a minute. Absent when never used.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// MetadataFetchedAt and MetadataExpiresAt say when a metadata document
	// client's document was last read and when it will be read again.
	MetadataFetchedAt *time.Time `json:"metadata_fetched_at,omitempty"`
	MetadataExpiresAt *time.Time `json:"metadata_expires_at,omitempty"`
}

// createClientRequest is the body for POST /oauth2/clients. It is a native
// huma typed Body (additionalProperties:false rejects unknown fields → 422),
// so the request schema auto-derives.
type createClientRequest struct {
	// Every field is omitempty so huma imposes no required constraint the
	// bridged strict-decoder did not: the legacy handler accepted bodies with
	// zero redirect_uris / absent grant_types (e.g. a public device-flow or a
	// client_credentials-only confidential client), validating per-grant later
	// on /authorize and /token. Marking any field required would 422 those
	// legitimate bodies.
	Name                    *string  `json:"name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	Scopes                  []string `json:"scopes,omitempty"`
	IsPublic                bool     `json:"is_public,omitempty"`
	TokenEndpointAuthMethod *string  `json:"token_endpoint_auth_method,omitempty"`
	PublicKeyPEM            *string  `json:"public_key_pem,omitempty"`
	JWKSURI                 *string  `json:"jwks_uri,omitempty"`
	EnforceGroupAssignment  bool     `json:"enforce_group_assignment,omitempty"`

	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris,omitempty"`
	BackchannelLogoutURI             *string  `json:"backchannel_logout_uri,omitempty" doc:"OIDC Back-Channel Logout endpoint: an https URL, or http to a loopback host, without a fragment."`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required,omitempty"`

	// App-launcher metadata (OIDC / RFC 7591). All optional. initiate_login_uri
	// must be https; client_uri and logo_uri must be absolute URLs.
	InitiateLoginURI *string `json:"initiate_login_uri,omitempty"`
	ClientURI        *string `json:"client_uri,omitempty"`
	LogoURI          *string `json:"logo_uri,omitempty"`

	_ struct{} `json:"-" additionalProperties:"false"`
}

// createClientInput is the native huma request wrapper for POST /oauth2/clients.
type createClientInput struct {
	Body createClientRequest
}

type createClientResponse struct {
	Client       clientJSON `json:"client"`
	ClientSecret *string    `json:"client_secret,omitempty"`
}

// createClientOutput wraps createClientResponse; DefaultStatus drives the 201.
// The body can carry a client secret, so it is never cached.
type createClientOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         createClientResponse
}

// patchClientRequest is the body for PATCH /oauth2/clients/{id}. Pointer
// fields are absent when not changing; an explicit Banned=false unbans. It is a
// native huma typed Body (additionalProperties:false → 422 on unknown fields).
type patchClientRequest struct {
	Name                   *string `json:"name,omitempty" doc:"Renames the client. Surrounding space is trimmed and an empty string clears the name; at most 200 characters, with no control characters. A metadata document client's name comes from its document and cannot be changed here."`
	Banned                 *bool   `json:"banned,omitempty"`
	BannedReason           *string `json:"banned_reason,omitempty"`
	PublicKeyPEM           *string `json:"public_key_pem,omitempty"`
	EnforceGroupAssignment *bool   `json:"enforce_group_assignment,omitempty"`

	// OIDC logout config. Any non-nil field triggers a logout-config update
	// (merged with the client's current values for the fields left nil).
	PostLogoutRedirectURIs           *[]string `json:"post_logout_redirect_uris,omitempty"`
	BackchannelLogoutURI             *string   `json:"backchannel_logout_uri,omitempty" doc:"OIDC Back-Channel Logout endpoint: an https URL, or http to a loopback host, without a fragment. An empty string turns back-channel logout off."`
	BackchannelLogoutSessionRequired *bool     `json:"backchannel_logout_session_required,omitempty"`

	// App-launcher metadata (OIDC / RFC 7591). Any non-nil field triggers a
	// launch-metadata update (merged with the client's current values for the
	// fields left nil). An explicit empty string clears the field.
	InitiateLoginURI *string `json:"initiate_login_uri,omitempty"`
	ClientURI        *string `json:"client_uri,omitempty"`
	LogoURI          *string `json:"logo_uri,omitempty"`

	RedirectURIs *[]string `json:"redirect_uris,omitempty" doc:"Replaces the client's registered redirect URIs. Each must pass the rules registration applies: an absolute URI using https, http to a loopback host, or a native-app custom scheme, never a script scheme such as javascript:. Cannot be empty for a client that may use the authorization_code grant. Authorization codes and consent prompts issued for a removed URI are refused. A metadata document client takes these from its document, so editing them answers 409."`
	Scopes       *[]string `json:"scopes,omitempty" doc:"Replaces the client's registered scopes: the ceiling for every later authorize, token and refresh request. Each entry is one token without whitespace; the list cannot be empty, since a client with no registered scopes may request any scope. A refresh that names no scope is narrowed to these. A metadata document client takes these from its document, so editing them answers 409."`

	_ struct{} `json:"-" additionalProperties:"false"`
}

// patchClientInput is the native huma request for PATCH /oauth2/clients/{id}:
// the {id} path param plus the typed JSON body.
type patchClientInput struct {
	ID   string `path:"id"`
	Body patchClientRequest
}

// clientOutput wraps a single clientJSON (the 200 body shared by patch).
type clientOutput struct {
	Body clientJSON
}

// toClientJSON converts a domain.OAuth2Client to its JSON shape.
func toClientJSON(c domain.OAuth2Client) clientJSON {
	return clientJSON{
		ID:                      c.ID,
		ClientID:                c.ClientID,
		Name:                    c.ClientName,
		RedirectURIs:            decodeScopes(c.RedirectURIs),
		GrantTypes:              decodeScopes(c.GrantTypes),
		Scopes:                  decodeScopes(c.Scopes),
		IsPublic:                c.IsPublic,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		JWKSURI:                 c.JWKSURI,
		HasPublicKey:            c.PublicKeyPEM != nil && *c.PublicKeyPEM != "",
		Banned:                  c.BannedAt != nil,
		BannedReason:            c.BannedReason,
		EnforceGroupAssignment:  c.EnforceGroupAssignment,
		CreatedAt:               c.CreatedAt,

		PostLogoutRedirectURIs:           decodeScopes(c.PostLogoutRedirectURIs),
		BackchannelLogoutURI:             c.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,

		InitiateLoginURI: c.InitiateLoginURI,
		ClientURI:        c.ClientURI,
		LogoURI:          c.LogoURI,

		Source:            clientSource(&c),
		LastUsedAt:        c.LastUsedAt,
		MetadataFetchedAt: c.MetadataFetchedAt,
		MetadataExpiresAt: c.MetadataExpiresAt,
	}
}

// isMetadataDocumentClient reports whether clientID names a metadata document
// client. An unknown client is not one; any other lookup failure is returned,
// so an edit guard built on it fails closed.
func isMetadataDocumentClient(ctx context.Context, host plugin.PluginHost, clientID string) (bool, error) {
	c, err := host.Repo().GetOAuth2ClientByClientID(ctx, clientID)
	switch {
	case errors.Is(err, yautherr.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return c.ClientIDMetadataDocument, nil
}

// errMetadataDocumentClientEdit answers an attempt to edit what a metadata
// document client's own document decides. The document is fetched again when
// its cache expires, so an edit here would not hold, and until then it would
// let the admin's values stand in for what the client's owner published. A
// ban, group gating and the fields the document does not set (logout URIs,
// initiate_login_uri, logo_uri) stay editable.
func errMetadataDocumentClientEdit() error {
	return huma.Error409Conflict("this client's name, client_uri, keys, redirect_uris and scopes come from its metadata document and cannot be edited here")
}

// editsDocumentDerivedFields reports whether req changes a field a metadata
// document client's document decides: name, client_uri, redirect_uris, scopes,
// or a public_key_pem, which would take precedence over the document's keys.
func (req patchClientRequest) editsDocumentDerivedFields() bool {
	return req.PublicKeyPEM != nil || req.ClientURI != nil || req.Name != nil ||
		req.RedirectURIs != nil || req.Scopes != nil
}

// handleCreateClient registers a new OAuth2 client. For confidential
// clients (is_public=false) a fresh secret is generated, hashed, and
// returned exactly once in the response.
//
// This is a native huma handler: huma parses + validates the typed Body
// (additionalProperties:false → 422 on unknown/malformed JSON), so the
// request schema auto-derives and the old strict-decoder bridge is gone.
// Business errors keep their original status: a server-side failure that
// the legacy handler wrote as RFC 6749 server_error (HTTP 500) becomes
// huma.Error500InternalServerError (problem+json, same 500). The 201 success
// shape ({client, client_secret}) is byte-identical.
func (p *oauth2Plugin) handleCreateClient(host plugin.PluginHost) func(context.Context, *createClientInput) (*createClientOutput, error) {
	return func(ctx context.Context, in *createClientInput) (*createClientOutput, error) {
		req := in.Body
		// Confidential clients used only for client_credentials and
		// public clients used for the device flow may legitimately
		// have zero redirect_uris. Validation is per-grant on the
		// /authorize and /token paths.

		// Same redirect-target policy dynamic registration applies (it sanitizes
		// in place, repairing the CR/LF terminals inject when wrapping long
		// URLs). This endpoint used to run sanitizeURL and nothing else, so an
		// admin could register redirect_uris: ["javascript:…"] — accepted by
		// /oauth/authorize, which compares by exact string, and handed to the
		// consent SPA with a live authorization code in the query. The refusal
		// happens BEFORE any repo write so a rejected client leaves no row.
		if reason := redirectURIsReason(req.RedirectURIs); reason != "" {
			return nil, huma.Error400BadRequest(reason)
		}
		if reason := redirectURIsReason(req.PostLogoutRedirectURIs); reason != "" {
			return nil, huma.Error400BadRequest(reason)
		}
		if reason := grantTypesReason(req.GrantTypes); reason != "" {
			return nil, huma.Error400BadRequest(reason)
		}
		// A confidential client is issued a secret; "none" would let it skip
		// presenting that secret, so the pair is contradictory.
		if !req.IsPublic && req.TokenEndpointAuthMethod != nil && *req.TokenEndpointAuthMethod == "none" {
			return nil, huma.Error400BadRequest(`token_endpoint_auth_method "none" is only for public clients; set is_public or choose a secret-based method`)
		}
		backchannelLogoutURI, bclReason := normalizeBackchannelLogoutURI(req.BackchannelLogoutURI)
		if bclReason != "" {
			return nil, huma.Error400BadRequest(bclReason)
		}

		// Validate the optional launcher metadata: initiate_login_uri must be
		// https; client_uri and logo_uri must be absolute URLs.
		initiateLoginURI, clientURI, logoURI, metaReason := normalizeLaunchMetadata(req.InitiateLoginURI, req.ClientURI, req.LogoURI)
		if metaReason != "" {
			return nil, huma.Error400BadRequest(metaReason)
		}

		clientID, err := randomHex(16)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		var secretHash *string
		var rawSecret *string
		if !req.IsPublic {
			s, err := randomHex(24)
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
			h, err := auth.HashPassword(s)
			if err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
			secretHash = &h
			rawSecret = &s
		}

		name, nameReason := normalizeClientName(req.Name)
		if nameReason != "" {
			return nil, huma.Error400BadRequest(nameReason)
		}
		now := time.Now().UTC()
		newClient := domain.NewOAuth2Client{
			ID:                      uuid.NewString(),
			ClientID:                clientID,
			ClientSecretHash:        secretHash,
			RedirectURIs:            rawJSON(req.RedirectURIs),
			ClientName:              name,
			GrantTypes:              rawJSON(req.GrantTypes),
			Scopes:                  rawJSON(req.Scopes),
			IsPublic:                req.IsPublic,
			CreatedAt:               now,
			TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
			PublicKeyPEM:            req.PublicKeyPEM,
			JWKSURI:                 req.JWKSURI,
			EnforceGroupAssignment:  req.EnforceGroupAssignment,

			PostLogoutRedirectURIs:           rawJSON(req.PostLogoutRedirectURIs),
			BackchannelLogoutURI:             backchannelLogoutURI,
			BackchannelLogoutSessionRequired: req.BackchannelLogoutSessionRequired,
			InitiateLoginURI:                 initiateLoginURI,
			ClientURI:                        clientURI,
			LogoURI:                          logoURI,
			LaunchMetadataVetted:             true,
		}
		if err := host.Repo().CreateOAuth2Client(ctx, newClient); err != nil {
			return nil, huma.Error500InternalServerError("create client: " + sanitizeErr(err))
		}
		stored, err := host.Repo().GetOAuth2ClientByClientID(ctx, clientID)
		if err != nil {
			return nil, huma.Error500InternalServerError("lookup created client: " + sanitizeErr(err))
		}
		return &createClientOutput{CacheControl: "no-store", Body: createClientResponse{
			Client:       toClientJSON(*stored),
			ClientSecret: rawSecret,
		}}, nil
	}
}

// handleGetClient fetches a single client by client_id (the path
// parameter is the client_id, not the row id, to match the rest of
// OAuth2's surface).
func (p *oauth2Plugin) handleGetClient(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		c, err := host.Repo().GetOAuth2ClientByClientID(r.Context(), id)
		if err != nil {
			if errors.Is(err, yautherr.ErrNotFound) {
				writeOAuthError(w, "invalid_request", "client not found")
				return
			}
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, toClientJSON(*c))
	}
}

// handleListClients returns all registered clients (admin enumeration). Each
// entry carries its banned status. The legacy "banned" key is kept for
// backward compatibility with callers that only read banned clients.
func (p *oauth2Plugin) handleListClients(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clients, err := host.Repo().ListOAuth2Clients(r.Context())
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		items := make([]clientJSON, 0, len(clients))
		banned := make([]clientJSON, 0)
		for _, c := range clients {
			j := toClientJSON(*c)
			items = append(items, j)
			if j.Banned {
				banned = append(banned, j)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items), "banned": banned})
	}
}

// handlePatchClient applies an admin's partial update to a client: ban/unban,
// public-key rotation (for private_key_jwt-authenticated clients), group
// assignment enforcement, logout and launch metadata, its name, and the
// registered redirect_uris and scopes. A field left out of the body is
// unchanged.
//
// Native huma handler: typed Body (additionalProperties:false → 422 on
// unknown/malformed JSON). Business errors keep their legacy status —
// invalid_request → 400 (huma.Error400BadRequest), server_error → 500
// (huma.Error500InternalServerError) — emitted as problem+json. The 200
// clientJSON body is unchanged.
func (p *oauth2Plugin) handlePatchClient(host plugin.PluginHost) func(context.Context, *patchClientInput) (*clientOutput, error) {
	return func(ctx context.Context, in *patchClientInput) (*clientOutput, error) {
		req := in.Body
		id := in.ID

		if req.editsDocumentDerivedFields() {
			isDocument, err := isMetadataDocumentClient(ctx, host, id)
			if err != nil {
				return nil, huma.Error500InternalServerError("client lookup failed")
			}
			if isDocument {
				return nil, errMetadataDocumentClientEdit()
			}
		}

		// Validate the redirect targets BEFORE any repo write: this handler
		// applies several independent mutations in sequence, and a 400 raised
		// halfway through would leave the earlier ones committed.
		if req.PostLogoutRedirectURIs != nil {
			if reason := redirectURIsReason(*req.PostLogoutRedirectURIs); reason != "" {
				return nil, huma.Error400BadRequest(reason)
			}
		}
		backchannelLogoutURI, bclReason := normalizeBackchannelLogoutURI(req.BackchannelLogoutURI)
		if bclReason != "" {
			return nil, huma.Error400BadRequest(bclReason)
		}
		edit, err := planRegistrationEdit(ctx, host, id, req.Name, req.RedirectURIs, req.Scopes)
		if err != nil {
			return nil, err
		}
		launch, err := planLaunchMetadataEdit(ctx, host, id, req.InitiateLoginURI, req.ClientURI, req.LogoURI)
		if err != nil {
			return nil, err
		}

		if req.Banned != nil {
			now := time.Now().UTC()
			var bannedAt *time.Time
			var reason *string
			if *req.Banned {
				bannedAt = &now
				reason = req.BannedReason
			}
			if _, err := host.Repo().SetOAuth2ClientBanned(ctx, id, bannedAt, reason); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if req.PublicKeyPEM != nil {
			if _, err := host.Repo().RotateOAuth2ClientPublicKey(ctx, id, req.PublicKeyPEM); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if req.EnforceGroupAssignment != nil {
			if err := host.Repo().SetClientEnforceGroupAssignment(ctx, id, *req.EnforceGroupAssignment); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if req.PostLogoutRedirectURIs != nil || req.BackchannelLogoutURI != nil || req.BackchannelLogoutSessionRequired != nil {
			// Merge against current values for the logout fields not provided.
			cur, err := host.Repo().GetOAuth2ClientByClientID(ctx, id)
			if err != nil {
				if errors.Is(err, yautherr.ErrNotFound) {
					return nil, huma.Error400BadRequest("client not found")
				}
				return nil, huma.Error500InternalServerError(err.Error())
			}
			plru := cur.PostLogoutRedirectURIs
			if req.PostLogoutRedirectURIs != nil {
				uris := *req.PostLogoutRedirectURIs
				for i := range uris {
					uris[i] = sanitizeURL(uris[i])
				}
				plru = rawJSON(uris)
			}
			bclURI := cur.BackchannelLogoutURI
			if req.BackchannelLogoutURI != nil {
				bclURI = backchannelLogoutURI // nil when the request sent "" to clear it
			}
			sessReq := cur.BackchannelLogoutSessionRequired
			if req.BackchannelLogoutSessionRequired != nil {
				sessReq = *req.BackchannelLogoutSessionRequired
			}
			if _, err := host.Repo().SetOAuth2ClientLogout(ctx, id, plru, bclURI, sessReq); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if launch != nil {
			if _, err := host.Repo().SetOAuth2ClientLaunchMetadata(ctx, id, launch.initiateLoginURI, launch.clientURI, launch.logoURI); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		if edit != nil {
			if err := applyRegistrationEdit(ctx, host, id, edit); err != nil {
				return nil, err
			}
			writeClientAudit(ctx, host, "oauth2.client.updated", id, edit.audit)
		}
		c, err := host.Repo().GetOAuth2ClientByClientID(ctx, id)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &clientOutput{Body: toClientJSON(*c)}, nil
	}
}

// launchMetadata is a client's launcher links as they will be saved.
type launchMetadata struct {
	initiateLoginURI, clientURI, logoURI *string
}

// planLaunchMetadataEdit merges the launcher fields a PATCH sent with the
// client's current values and validates the result, before anything is
// written: an empty string clears a field, initiate_login_uri must be https,
// and client_uri and logo_uri absolute URLs. It returns nil when the body
// sent none of the three.
//
// Saving marks all three vetted, so a field the PATCH left out keeps its
// current value only when that value was already vetted. On a client whose
// launch metadata nobody vouched for, the fields the admin did not send are
// cleared rather than vouched for unseen. A metadata document client always
// keeps its client_uri, which its document sets and admins cannot edit.
func planLaunchMetadataEdit(ctx context.Context, host plugin.PluginHost, id string, initiateLoginURI, clientURI, logoURI *string) (*launchMetadata, error) {
	if initiateLoginURI == nil && clientURI == nil && logoURI == nil {
		return nil, nil
	}
	cur, err := host.Repo().GetOAuth2ClientByClientID(ctx, id)
	if err != nil {
		if errors.Is(err, yautherr.ErrNotFound) {
			return nil, huma.Error400BadRequest("client not found")
		}
		return nil, huma.Error500InternalServerError(err.Error())
	}
	keepOrSent := func(sent, stored *string) *string {
		if sent != nil {
			return sent
		}
		if cur.LaunchMetadataVetted {
			return stored
		}
		return nil
	}
	keptClientURI := keepOrSent(clientURI, cur.ClientURI)
	if cur.ClientIDMetadataDocument {
		keptClientURI = cur.ClientURI
	}
	nInitiate, nClient, nLogo, reason := normalizeLaunchMetadata(
		keepOrSent(initiateLoginURI, cur.InitiateLoginURI),
		keptClientURI,
		keepOrSent(logoURI, cur.LogoURI),
	)
	if reason != "" {
		return nil, huma.Error400BadRequest(reason)
	}
	return &launchMetadata{initiateLoginURI: nInitiate, clientURI: nClient, logoURI: nLogo}, nil
}

// banRequest is the body for POST /oauth2/clients/{id}/ban.
type banRequest struct {
	Reason string `json:"reason"`
}

// rotatePublicKeyRequest is the body for POST /oauth2/clients/{id}/rotate-public-key.
type rotatePublicKeyRequest struct {
	PublicKeyPEM string `json:"public_key_pem"`
}

// handleBanClient bans a client and writes an "oauth2.client.banned"
// audit log with the acting admin's id.
func (p *oauth2Plugin) handleBanClient(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req banRequest
		r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeOAuthError(w, "invalid_request", err.Error())
			return
		}
		id := r.PathValue("id")
		now := time.Now().UTC()
		var reason *string
		if req.Reason != "" {
			reason = &req.Reason
		}
		ok, err := host.Repo().SetOAuth2ClientBanned(r.Context(), id, &now, reason)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		if !ok {
			writeOAuthError(w, "invalid_request", "client not found")
			return
		}
		c, err := host.Repo().GetOAuth2ClientByClientID(r.Context(), id)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		logClientAuditEvent(r, host, "oauth2.client.banned", id, map[string]any{"reason": req.Reason})
		writeJSON(w, http.StatusOK, toClientJSON(*c))
	}
}

// handleUnbanClient clears banned_at and banned_reason on a client and
// writes an "oauth2.client.unbanned" audit log.
func (p *oauth2Plugin) handleUnbanClient(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		ok, err := host.Repo().SetOAuth2ClientBanned(r.Context(), id, nil, nil)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		if !ok {
			writeOAuthError(w, "invalid_request", "client not found")
			return
		}
		c, err := host.Repo().GetOAuth2ClientByClientID(r.Context(), id)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		logClientAuditEvent(r, host, "oauth2.client.unbanned", id, nil)
		writeJSON(w, http.StatusOK, toClientJSON(*c))
	}
}

// handleRotatePublicKey replaces the client's registered public_key_pem
// (used for private_key_jwt verification). The submitted PEM is parsed
// to ensure it is a valid RSA or EC public key before persisting.
func (p *oauth2Plugin) handleRotatePublicKey(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req rotatePublicKeyRequest
		r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeOAuthError(w, "invalid_request", err.Error())
			return
		}
		if req.PublicKeyPEM == "" {
			writeOAuthError(w, "invalid_request", "public_key_pem is required")
			return
		}
		if _, err := parsePEMKey(req.PublicKeyPEM); err != nil {
			writeOAuthError(w, "invalid_request", "public_key_pem is not a valid RSA or EC public key: "+sanitizeErr(err)) // nosemgrep: go.lang.security.injection.tainted-sql-string.tainted-sql-string
			return
		}
		id := r.PathValue("id")
		isDocument, err := isMetadataDocumentClient(r.Context(), host, id)
		if err != nil {
			writeOAuthError(w, "server_error", "client lookup failed")
			return
		}
		if isDocument {
			writeJSON(w, http.StatusConflict, oauthError{Error: "invalid_request", ErrorDescription: "this client's keys come from its metadata document and cannot be rotated here"})
			return
		}
		pem := req.PublicKeyPEM
		ok, err := host.Repo().RotateOAuth2ClientPublicKey(r.Context(), id, &pem)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		if !ok {
			writeOAuthError(w, "invalid_request", "client not found")
			return
		}
		// Drop any cached JWKS for this client. Public-key path is keyed
		// by jwks_uri, so it is unaffected here, but a safe no-op.
		c, err := host.Repo().GetOAuth2ClientByClientID(r.Context(), id)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		logClientAuditEvent(r, host, "oauth2.client.public_key_rotated", id, nil)
		writeJSON(w, http.StatusOK, toClientJSON(*c))
	}
}

// rotateSecretInput is the request for POST /oauth2/clients/{id}/rotate-secret.
type rotateSecretInput struct {
	ID string `path:"id"`
}

// handleRotateClientSecret gives a confidential client a new secret and
// returns it, once, in the same {client, client_secret} shape as create. The
// old secret stops authenticating as soon as the new hash is written. Tokens
// already issued are left alone; a refresh still needs the new secret.
//
// A public client has no secret, a metadata document client authenticates
// as its document says, and a private_key_jwt client never presents its
// secret, so all three are refused with 409 and nothing changes.
func (p *oauth2Plugin) handleRotateClientSecret(host plugin.PluginHost) func(context.Context, *rotateSecretInput) (*createClientOutput, error) {
	return func(ctx context.Context, in *rotateSecretInput) (*createClientOutput, error) {
		cur, err := host.Repo().GetOAuth2ClientByClientID(ctx, in.ID)
		switch {
		case errors.Is(err, yautherr.ErrNotFound):
			return nil, huma.Error404NotFound("client not found")
		case err != nil:
			return nil, huma.Error500InternalServerError("client lookup failed")
		}
		if reason := secretRotationRefusal(cur); reason != "" {
			return nil, huma.Error409Conflict(reason)
		}

		secret, err := randomHex(24)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		hash, err := auth.HashPassword(secret)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		rotated, err := host.Repo().RotateOAuth2ClientSecret(ctx, in.ID, hash)
		if err != nil {
			return nil, huma.Error500InternalServerError(sanitizeErr(err))
		}
		if !rotated {
			return nil, huma.Error409Conflict("this client has no secret to rotate")
		}
		writeClientAudit(ctx, host, "oauth2.client.secret_rotated", in.ID, nil)

		updated, err := host.Repo().GetOAuth2ClientByClientID(ctx, in.ID)
		if err != nil {
			return nil, huma.Error500InternalServerError("lookup rotated client: " + sanitizeErr(err))
		}
		return &createClientOutput{CacheControl: "no-store", Body: createClientResponse{Client: toClientJSON(*updated), ClientSecret: &secret}}, nil
	}
}

// secretRotationRefusal says why c has no secret an admin can rotate, or ""
// when it has one.
func secretRotationRefusal(c *domain.OAuth2Client) string {
	switch {
	case c.ClientIDMetadataDocument:
		return "this client authenticates as its metadata document says and has no secret to rotate"
	case c.IsPublic:
		return "a public client has no secret to rotate"
	case c.TokenEndpointAuthMethod != nil && *c.TokenEndpointAuthMethod == "private_key_jwt":
		return "this client authenticates with private_key_jwt; rotate its public key instead"
	}
	return ""
}

// logClientAuditEvent records an OAuth2 client admin event. extra is
// merged into the audit metadata alongside admin_id and client_id.
func logClientAuditEvent(r *http.Request, host plugin.PluginHost, eventType, clientID string, extra map[string]any) {
	writeClientAudit(r.Context(), host, eventType, clientID, extra)
}

// writeClientAudit is logClientAuditEvent for handlers that hold a context
// rather than the request.
func writeClientAudit(ctx context.Context, host plugin.PluginHost, eventType, clientID string, extra map[string]any) {
	meta := map[string]any{"client_id": clientID}
	if au, ok := middleware.AuthUserFromContext(ctx); ok && au != nil {
		meta["admin_id"] = au.User.ID
	}
	for k, v := range extra {
		meta[k] = v
	}
	raw, _ := json.Marshal(meta)
	// WriteAudit, not LogAuditEvent: client secret rotations, bans and
	// public-key swaps are exactly the rows a SIEM is watching for, and
	// writing straight to the repo skipped the recorder hook that feeds
	// audit export.
	_ = plugin.WriteAudit(ctx, host, domain.NewAuditLog{
		ID:        uuid.NewString(),
		EventType: eventType,
		Metadata:  raw,
		CreatedAt: time.Now().UTC(),
	})
}

// handleDeleteClient soft-deletes (bans) a client. Hard delete is not
// exposed because issued tokens still reference the client.
func (p *oauth2Plugin) handleDeleteClient(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		now := time.Now().UTC()
		reason := stringPtr("deleted via DELETE /oauth2/clients/" + id)
		ok, err := host.Repo().SetOAuth2ClientBanned(r.Context(), id, &now, reason)
		if err != nil {
			writeOAuthError(w, "server_error", err.Error())
			return
		}
		if !ok {
			writeOAuthError(w, "invalid_request", "client not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
