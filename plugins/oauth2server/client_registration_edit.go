package oauth2server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/danielgtaylor/huma/v2"

	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

// registrationEdit is a validated change to a client's redirect_uris and
// scopes, ready to write. A nil field leaves that column as it is. audit
// records which fields changed, with their previous and new values.
type registrationEdit struct {
	redirectURIs json.RawMessage
	scopes       json.RawMessage
	audit        map[string]any
}

// planRegistrationEdit validates an admin PATCH's redirect_uris and scopes
// against the rules registration applies and against the client they would
// leave behind. It reads but never writes, so handlePatchClient can call it
// before any of its mutations. It returns nil when the body changes neither
// field.
func planRegistrationEdit(ctx context.Context, host plugin.PluginHost, clientID string, redirectURIs, scopes *[]string) (*registrationEdit, error) {
	if redirectURIs == nil && scopes == nil {
		return nil, nil
	}
	cur, err := host.Repo().GetOAuth2ClientByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, yautherr.ErrNotFound) {
			return nil, huma.Error400BadRequest("client not found")
		}
		return nil, huma.Error500InternalServerError(err.Error())
	}
	if reason := registrationEditReason(cur, redirectURIs, scopes); reason != "" {
		return nil, huma.Error400BadRequest(reason)
	}

	edit := &registrationEdit{}
	var changed []string
	previous := map[string]any{}
	current := map[string]any{}
	if redirectURIs != nil {
		old := decodeScopes(cur.RedirectURIs)
		if !slices.Equal(old, *redirectURIs) {
			edit.redirectURIs = scopesJSON(*redirectURIs)
			changed = append(changed, "redirect_uris")
			previous["redirect_uris"] = old
			current["redirect_uris"] = *redirectURIs
		}
	}
	if scopes != nil {
		old := decodeScopes(cur.Scopes)
		if !slices.Equal(old, *scopes) {
			edit.scopes = scopesJSON(*scopes)
			changed = append(changed, "scopes")
			previous["scopes"] = old
			current["scopes"] = *scopes
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}
	edit.audit = map[string]any{"changed": changed, "previous": previous, "current": current}
	return edit, nil
}

// registrationEditReason returns "" when the new values are acceptable for
// client c, or the reason they are not. Redirect URIs go through
// redirectURIsReason, the policy every registration path applies (it
// sanitizes them in place, so the caller writes what was validated).
//
// Two shapes registration allows are refused here, because an edit would
// produce them on a client already in use: an interactive client with nowhere
// to send its authorization codes, and an empty scope list, which
// clientScopesAllowed reads as "any scope". A client that stores no
// grant_types counts as interactive here, because clientGrantAllowed lets it
// use every grant, authorization_code included; it therefore keeps at least
// one redirect URI.
func registrationEditReason(c *domain.OAuth2Client, redirectURIs, scopes *[]string) string {
	if redirectURIs != nil {
		if reason := redirectURIsReason(*redirectURIs); reason != "" {
			return reason
		}
		if len(*redirectURIs) == 0 && clientGrantAllowed(c, grantTypeAuthorizationCode) {
			return "redirect_uris cannot be empty for a client that may use the authorization_code grant"
		}
	}
	if scopes != nil {
		if len(*scopes) == 0 {
			return "scopes cannot be empty: a client with no registered scopes may request any scope"
		}
		if reason := scopeListReason(*scopes); reason != "" {
			return reason
		}
	}
	return ""
}

// scopeListReason holds a scope list to what dynamic registration can store:
// its space-delimited scope string is split with splitScopes, so every entry
// is one non-empty token without whitespace.
func scopeListReason(scopes []string) string {
	for _, s := range scopes {
		if tokens := splitScopes(s); len(tokens) != 1 || tokens[0] != s {
			return "scope " + strconv.Quote(s) + " must be a single non-empty token without whitespace"
		}
	}
	return ""
}

// narrowToRegisteredScopes drops from scopes any scope the client's current
// registration no longer covers. A client that registers no scopes is
// unconstrained, as clientScopesAllowed treats it.
func narrowToRegisteredScopes(c *domain.OAuth2Client, scopes []string) []string {
	registered := decodeScopes(c.Scopes)
	if len(registered) == 0 {
		return scopes
	}
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if slices.Contains(registered, s) {
			out = append(out, s)
		}
	}
	return out
}
