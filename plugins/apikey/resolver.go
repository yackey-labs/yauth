package apikey

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"time"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

// headerName is the request header the resolver inspects.
const headerName = "X-Api-Key"

// apiKeyResolver authenticates a request via the X-Api-Key header.
//
// The recognized/error contract is the standard middleware.AuthResolver
// one:
//
//   - No header, or header that does not parse as a valid <tag>_<prefix>_<secret>
//     triple, returns recognized=false so the middleware can move on to
//     the next resolver.
//   - A well-formed header with a missing prefix, expired key, or
//     hash mismatch returns recognized=true with yautherr.ErrUnauthorized
//     (or ErrTokenExpired). The middleware short-circuits the chain and
//     responds 401 — subsequent resolvers are NOT consulted, which is
//     deliberate: a syntactically valid X-Api-Key that fails verification
//     is a credential rejection, not a "wrong credential type".
//
// LastUsedAt update strategy:
//
//	The resolver fires UpdateAPIKeyLastUsed in a background goroutine on
//	every successful Resolve. This is intentionally best-effort and async:
//	the request path must not block on the update, and a transient backend
//	failure (or shutdown race) must not fail an otherwise-valid request.
//	The trade-off is that very high-throughput keys may see momentarily
//	stale last_used_at — acceptable for the analytics use case this column
//	feeds. The fire-and-forget context is detached from the request so the
//	update survives request cancellation.
type apiKeyResolver struct {
	host      plugin.PluginHost
	prefixTag string
}

// newResolver constructs an apiKeyResolver bound to host and the
// configured prefix-tag.
func newResolver(host plugin.PluginHost, prefixTag string) *apiKeyResolver {
	return &apiKeyResolver{host: host, prefixTag: prefixTag}
}

// Name implements middleware.AuthResolver.
func (r *apiKeyResolver) Name() string { return "api-key" }

// Resolve implements middleware.AuthResolver.
func (r *apiKeyResolver) Resolve(req *http.Request) (*domain.AuthUser, bool, error) {
	header := req.Header.Get(headerName)
	if header == "" {
		return nil, false, nil
	}

	prefix, secret, ok := ParseHeader(header, r.prefixTag)
	if !ok {
		// Malformed header — let the next resolver try, or fall through
		// to 401 at the end of the chain. We do NOT short-circuit here:
		// a value such as "Bearer xxx" might appear in X-Api-Key by
		// accident and that should not preempt a real Bearer resolver.
		return nil, false, nil
	}

	repo := r.host.Repo()
	ctx := req.Context()

	rec, err := repo.GetAPIKeyByPrefix(ctx, prefix)
	if err != nil {
		if errors.Is(err, yautherr.ErrNotFound) {
			return nil, true, yautherr.ErrUnauthorized
		}
		return nil, true, err
	}

	// Prove the caller HOLDS the credential before reporting anything about
	// the row behind it. The hex prefix is deliberately non-secret — GET
	// /api-keys returns it and it shows up in logs and dashboards — so
	// answering "expired" ahead of the hash comparison let anyone who had
	// merely seen a prefix distinguish "a real key that has lapsed" from "no
	// such key", which is exactly the fact the secret check exists to gate.
	// yauth re-exports both sentinels (ErrTokenExpired, ErrUnauthorized) and
	// an embedder that drives middleware.ResolveAuth branches on them, so
	// this belongs at the resolver contract and not at the HTTP rendering,
	// where yauth's own router happens to flatten both to a bare 401.
	incoming := hashSecret(secret)
	if subtle.ConstantTimeCompare([]byte(incoming), []byte(rec.KeyHash)) != 1 {
		return nil, true, yautherr.ErrUnauthorized
	}

	// Expiry is still enforced, and still reported as ErrTokenExpired — the
	// holder of a correct secret is entitled to be told why their key stopped
	// working. Only the ORDER changed.
	//
	// This branch is live on Postgres: GetAPIKeyByPrefix is
	// `SELECT * FROM yauth_api_keys WHERE key_prefix = $1 LIMIT 1` with no
	// expiry predicate. (repo/memrepo filters expired rows away itself, which
	// is why the ordering went unnoticed.)
	if rec.ExpiresAt != nil && !rec.ExpiresAt.UTC().After(time.Now().UTC()) {
		return nil, true, yautherr.ErrTokenExpired
	}

	// Org-scoped (service account) key path: yauth #91 / yauth-go #19.
	// The credential carries no logged-in user — the bearer is the
	// organization in the role recorded on the key row. We synthesise
	// an AuthUser whose User.ID is the human creator (so existing
	// audit code keeps working) and tag the Principal as a service
	// account so explicit downstream gates can distinguish.
	if rec.OrganizationID != nil {
		creator, err := repo.GetUserByID(ctx, rec.CreatedByUserID)
		if err != nil {
			if !errors.Is(err, yautherr.ErrNotFound) {
				return nil, true, err
			}
			// Creator was deleted. The key belongs to the org, not the
			// creator (DeleteUser deliberately keeps org keys), so it
			// keeps working. Stand in a bare user carrying only the
			// creator's id as the audit pointer: no email, no global
			// role. Nothing on the service-account path reads more —
			// every user-identity gate (admin, active-org hydration,
			// install-admin) refuses or skips service-account principals.
			creator = &domain.User{ID: rec.CreatedByUserID}
		}
		// A banned creator does NOT invalidate the org key on its
		// own (the key belongs to the org, not the creator). The
		// upstream audit trail records the creator anyway.
		r.touchLastUsed(rec.ID)
		principal := domain.NewServiceAccountPrincipal(
			*rec.OrganizationID, rec.ID, rec.CreatedByUserID)
		// Carry the key's role on the principal, not just on the
		// mutable AuthUser.OrgRole field: active-org hydration resolves
		// OrgRole from the user row it is handed, so the creator's role
		// could otherwise land on a machine principal. The principal is
		// what org authorization reads.
		principal.Role = rec.Role
		// Same reasoning for the key's explicit permission list: it is a
		// least-privilege control the operator set at mint time, so it has to
		// travel with the credential to the gate that reads it. See
		// middleware.EffectiveOrgPermissions.
		principal.Scopes = auth.DecodeScopes(rec.Scopes)
		au := &domain.AuthUser{
			User:        *creator,
			Method:      domain.AuthMethodServiceAccount,
			IssuedAt:    rec.CreatedAt,
			ActiveOrgID: rec.OrganizationID,
			OrgRole:     rec.Role,
			Principal:   principal,
		}
		return au, true, nil
	}

	// User-scoped key path.
	if rec.UserID == nil {
		// Defensive — every row has exactly one owner per the
		// invariant. A nil UserID with nil OrganizationID indicates
		// data corruption; treat as 401.
		return nil, true, yautherr.ErrUnauthorized
	}
	user, err := repo.GetUserByID(ctx, *rec.UserID)
	if err != nil {
		if errors.Is(err, yautherr.ErrNotFound) {
			return nil, true, yautherr.ErrUnauthorized
		}
		return nil, true, err
	}
	if user.Banned {
		return nil, true, yautherr.ErrUserBanned
	}
	// A user-scoped key is the owner's credential, so it lives and dies with
	// the owner's ability to authenticate — suspended (offboarded) or staged
	// (scheduled start not yet reached) rejects the key on every request, the
	// same predicate the cookie path (middleware) and the bearer resolver
	// apply. Without this, POST /admin/users/{id}/suspend killed sessions and
	// refresh tokens while the offboarded user's personal API key kept
	// working.
	if !user.CanAuthenticate(time.Now().UTC()) {
		return nil, true, yautherr.ErrUnauthorized
	}

	r.touchLastUsed(rec.ID)

	// A user-scoped key with an explicit scope list is a NARROWED
	// credential, not the user's full authority. Carry the list onto the
	// principal so HasScope can enforce it and RequireUserPrincipal refuses
	// it on credential-minting / MFA-changing routes. A key with no list
	// keeps the historical "owner's credential" behaviour.
	principal := domain.NewUserPrincipal(user.ID)
	if len(rec.Scopes) > 0 {
		scopes := auth.DecodeScopes(rec.Scopes)
		if scopes == nil {
			// The column is present but unreadable. Treating that as "no
			// list" would silently grant the key its owner's full authority;
			// fail closed instead.
			return nil, true, yautherr.ErrUnauthorized
		}
		if len(scopes) > 0 {
			principal = domain.NewNarrowedUserPrincipal(user.ID, scopes)
		}
	}

	return &domain.AuthUser{
		User:      *user,
		Method:    domain.AuthMethodAPIKey,
		IssuedAt:  rec.CreatedAt,
		Principal: principal,
	}, true, nil
}

// touchLastUsed fires UpdateAPIKeyLastUsed asynchronously. Errors are
// swallowed — see the package godoc for the best-effort rationale. The
// context is detached from the request so the write survives a fast
// client disconnect.
func (r *apiKeyResolver) touchLastUsed(id string) {
	repo := r.host.Repo()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = repo.UpdateAPIKeyLastUsed(ctx, id, time.Now().UTC())
	}()
}
