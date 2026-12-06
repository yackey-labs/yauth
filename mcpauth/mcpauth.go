// Package mcpauth wires the root-level OAuth 2.1 discovery surface an MCP
// server needs in front of a yauth-go authorization server.
//
// # Why this package exists
//
// yauth registers every plugin route at the root of its own mux with an empty
// prefix (yauth.New(...).Router() is meant to be mounted under a prefix via
// http.StripPrefix("/api/auth", ...)). The oauth2server plugin therefore serves
// its RFC 8414 metadata at "{mount}/.well-known/oauth-authorization-server" —
// i.e. "/api/auth/.well-known/...". But the MCP authorization spec (and the
// OAuth clients that implement it, including Claude Code) discover the
// authorization server from two documents that MUST live at the resource
// server's ROOT:
//
//	GET /.well-known/oauth-protected-resource     (RFC 9728)
//	GET /.well-known/oauth-authorization-server   (RFC 8414)
//
// yauth cannot register these from a plugin because a plugin only sees the
// mount prefix, not the root mux. Every server that has stood up an MCP
// endpoint on yauth has therefore hand-rolled the same four pieces of glue:
//
//  1. a root /.well-known/oauth-protected-resource handler (RFC 9728), which
//     yauth does not emit at all;
//  2. a root (and RFC 8414 §3.1 path-suffixed) /.well-known/oauth-authorization-server
//     alias that proxies into yauth and rewrites authorization_endpoint to a
//     browser-facing consent page instead of yauth's JSON authorize endpoint;
//  3. a 401 that carries WWW-Authenticate: Bearer resource_metadata="…" so the
//     client can auto-discover the metadata, and an application/json body so MCP
//     clients can parse it (yauth's RequireAuth answers text/plain);
//  4. an HTML consent page for browser callers, because yauth's GET
//     /oauth/authorize returns a JSON consent payload, not a page.
//
// mcpauth.Mount handles (1) and (2); mcpauth.Guard handles (3); and the SPA
// ConsentScreen components in @yackey-labs/yauth-ui-solidjs /
// @yackey-labs/yauth-ui-vue (or HTMLConsentHandler here) handle (4).
//
// # Usage
//
//	mux := http.NewServeMux()
//	// yauth itself, mounted under /api/auth.
//	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
//	// Root discovery so MCP clients can find the AS.
//	mcpauth.Mount(mux, ya, mcpauth.Config{
//		AuthBasePath: "/api/auth",
//		ConsentPath:  "/authorize", // your SPA route that renders ConsentScreen
//	})
//	// Guard the MCP endpoint; 401s now carry RFC 9728 WWW-Authenticate.
//	mux.Handle("/mcp", mcpauth.Guard(ya, mcpHandler))
//	mux.Handle("/mcp/", mcpauth.Guard(ya, mcpHandler))
package mcpauth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/middleware"
)

// Config describes how the yauth authorization server is exposed so mcpauth can
// build correct absolute URLs and proxy into it.
type Config struct {
	// AuthBasePath is the path prefix the yauth router is mounted under on the
	// root mux, e.g. "/api/auth". It is advertised as the authorization server
	// in the protected-resource metadata, so it must match the StripPrefix
	// mount exactly. Required.
	AuthBasePath string

	// PublicURL is the canonical external origin of this resource server, e.g.
	// "https://mcp.example.com" (scheme + host, no trailing slash). When set,
	// the discovery documents are built from it instead of the request's Host
	// header. Set it in production: it makes the documents immune to Host-header
	// spoofing / response cache-poisoning, and it keeps the URLs mcpauth emits
	// (resource, authorization_endpoint) consistent with the oauth2server
	// Issuer-derived URLs (token_endpoint, the metadata issuer) — a mismatch
	// makes strict OAuth clients reject the metadata. When empty, mcpauth falls
	// back to the request Host (handy for local dev behind no proxy).
	PublicURL string

	// ConsentPath is the in-app route that renders the consent UI (the SPA
	// ConsentScreen component, or HTMLConsentHandler for a non-SPA server),
	// e.g. "/authorize". Mount rewrites authorization_endpoint in the proxied
	// RFC 8414 / OIDC metadata to this path so a browser lands on the consent
	// page instead of yauth's JSON authorize endpoint. If empty, the raw yauth
	// authorize endpoint is advertised unchanged.
	ConsentPath string

	// Scopes is the app's scope catalog: the single source of truth for which
	// scopes this resource understands and what each one means. When set,
	// Mount advertises the scope names alone in the protected-resource
	// metadata (scopes_supported), and appends them to yauth's own
	// scopes_supported (openid, email, profile, groups) in the proxied RFC
	// 8414 and OIDC discovery documents, each scope listed once.
	// HTMLConsentHandler renders each scope's Description so the user sees
	// plain language, not raw scope strings — and the same catalog, mirrored
	// in TS, feeds the SPA ConsentScreen's scopeDescriptions. Different apps
	// just pass a different catalog. Optional.
	Scopes []Scope

	// ResourceName, when set, is echoed in the protected-resource metadata's
	// resource_name (RFC 9728 §2). Optional but nice for client consent UIs.
	ResourceName string
}

// Scope is one OAuth scope the resource understands, paired with the
// human-readable description shown on the consent screen.
type Scope struct {
	Name        string
	Description string
}

// names returns just the scope identifiers, in catalog order.
func (c Config) scopeNames() []string {
	if len(c.Scopes) == 0 {
		return nil
	}
	out := make([]string, len(c.Scopes))
	for i, s := range c.Scopes {
		out[i] = s.Name
	}
	return out
}

// Mount registers the root-level discovery endpoints on root:
//
//	GET /.well-known/oauth-protected-resource            (RFC 9728)
//	GET /.well-known/oauth-authorization-server          (RFC 8414, patched)
//	GET /.well-known/oauth-authorization-server/{suffix}  (RFC 8414 §3.1)
//	GET /.well-known/openid-configuration                (OIDC Discovery)
//	GET /.well-known/openid-configuration/{suffix}
//
// The oauth-authorization-server and openid-configuration documents are proxied
// out of ya.Router() so they always reflect yauth's real capabilities; only
// authorization_endpoint is rewritten (to Config.ConsentPath) so browsers reach
// the consent UI. All endpoints are public — no credential required — which is
// what the discovery spec mandates.
func Mount(root *http.ServeMux, ya *yauth.YAuth, cfg Config) {
	if cfg.PublicURL == "" {
		// Item-10 visibility: with no PublicURL the Host header (and the
		// attacker-writable X-Forwarded-Proto) chooses the URLs mcpauth
		// emits. It cannot be fixed here — externalOrigin must work behind
		// a TLS-terminating proxy, where nothing this layer can see
		// distinguishes a forwarded https from a forged one — so it is
		// said once, loudly, at mount time. Logged every Mount rather
		// than sync.Once: Mount runs once per process in real servers;
		// Once would also hide the warning from tests that mount twice.
		if l := ya.Logger(); l != nil {
			l.Warn("mcpauth: Config.PublicURL is empty — discovery/callback URLs derive from " +
				"the request Host header (and X-Forwarded-Proto). Set PublicURL to the canonical " +
				"external origin in production so the documents are immune to Host-header spoofing")
		}
	}
	yaRouter := ya.Router()

	// These discovery documents are fetched cross-origin by browser-based
	// relying parties: an OIDC SPA reads openid-configuration via fetch before
	// it can begin a login. yauth's Router() applies the configured CORS policy
	// to its own routes, but these root aliases are served by mcpauth's own
	// handlers — and wellKnownMetadata proxies yauth's doc through a recorder
	// that drops the inner router's response headers — so without wrapping them
	// here the browser blocks the response for lack of an
	// Access-Control-Allow-Origin header. cors mirrors yauth's policy and is a
	// no-op when no origins are configured.
	cors := corsFromYAuth(ya)

	root.Handle("GET /.well-known/oauth-protected-resource", cors(protectedResource(cfg)))

	asMeta := cors(wellKnownMetadata(yaRouter, cfg, "/.well-known/oauth-authorization-server"))
	root.Handle("GET /.well-known/oauth-authorization-server", asMeta)
	// RFC 8414 §3.1 inserts the well-known segment between host and the issuer
	// path (".../oauth-authorization-server/api/auth"); some MCP clients probe
	// that form. Serve the same patched document for any suffix.
	root.Handle("GET /.well-known/oauth-authorization-server/", asMeta)

	// OIDC discovery is patched the same way: OIDC relying parties (e.g. yauth's
	// ssooidc) read authorization_endpoint from here, and it must point at the
	// consent UI, not yauth's JSON /oauth/authorize.
	oidc := cors(wellKnownMetadata(yaRouter, cfg, "/.well-known/openid-configuration"))
	root.Handle("GET /.well-known/openid-configuration", oidc)
	root.Handle("GET /.well-known/openid-configuration/", oidc)
}

// corsFromYAuth builds a CORS wrapper mirroring ya's configured cross-origin
// policy, so the root discovery aliases honor the same allowed origins as
// yauth's own routes. middleware.CORS returns the handler unchanged when no
// origins are configured, so this is a no-op in that case.
func corsFromYAuth(ya *yauth.YAuth) func(http.Handler) http.Handler {
	c := ya.Config().CORS
	return middleware.CORS(middleware.CORSConfig{
		AllowedOrigins:   c.AllowedOrigins,
		AllowedMethods:   c.AllowedMethods,
		AllowedHeaders:   c.AllowedHeaders,
		AllowCredentials: c.AllowCredentials,
		MaxAge:           c.MaxAge,
	})
}

// protectedResource serves RFC 9728 OAuth 2.0 Protected Resource Metadata. It
// points MCP clients at the yauth authorization server (Config.AuthBasePath)
// without any static client configuration.
func protectedResource(cfg Config) http.HandlerFunc {
	base := strings.TrimRight(cfg.AuthBasePath, "/")
	return func(w http.ResponseWriter, r *http.Request) {
		origin := cfg.originFor(r)
		doc := map[string]any{
			"resource":                 origin,
			"authorization_servers":    []string{origin + base},
			"bearer_methods_supported": []string{"header"},
		}
		if names := cfg.scopeNames(); len(names) > 0 {
			doc["scopes_supported"] = names
		}
		if cfg.ResourceName != "" {
			doc["resource_name"] = cfg.ResourceName
		}
		writeJSON(w, http.StatusOK, doc)
	}
}

// wellKnownMetadata proxies one of yauth's discovery documents (RFC 8414
// oauth-authorization-server, or OIDC openid-configuration) and rewrites
// authorization_endpoint to the in-app consent route so browser-driven flows
// (MCP clients AND OIDC relying parties) render the consent UI instead of
// receiving yauth's raw JSON consent payload.
//
// The app's scope catalog is appended to yauth's scopes_supported rather than
// replacing it: both documents describe yauth's authorization server, and an
// OIDC relying party configured from the root issuer must still find openid,
// email, profile and groups there. MCP clients choose scopes from the
// protected-resource metadata, which lists the catalog alone.
func wellKnownMetadata(yaRouter http.Handler, cfg Config, internalPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		status, _, body := proxyFetch(yaRouter, r, internalPath)
		if status != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return
		}
		var doc map[string]json.RawMessage
		if json.Unmarshal(body, &doc) != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
			return
		}
		if cfg.ConsentPath != "" {
			authz := cfg.originFor(r) + "/" + strings.TrimLeft(cfg.ConsentPath, "/")
			doc["authorization_endpoint"], _ = json.Marshal(authz)
		}
		if names := cfg.scopeNames(); len(names) > 0 {
			var scopes []string
			_ = json.Unmarshal(doc["scopes_supported"], &scopes)
			for _, n := range names {
				if !slices.Contains(scopes, n) {
					scopes = append(scopes, n)
				}
			}
			doc["scopes_supported"], _ = json.Marshal(scopes)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(doc)
	}
}

// proxyFetch replays r against yaRouter with the path rewritten to
// internalPath (yauth registers its routes at mux root, so the AuthBasePath
// prefix must be stripped). It returns the recorded status, headers, and body.
func proxyFetch(yaRouter http.Handler, r *http.Request, internalPath string) (int, http.Header, []byte) {
	rec := httptest.NewRecorder()
	r2 := r.Clone(r.Context())
	r2.URL.Path = internalPath
	yaRouter.ServeHTTP(rec, r2)
	res := rec.Result()
	defer res.Body.Close() //nolint:errcheck
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, body
}

// Guard authenticates a request via yauth's full resolver chain (session
// cookie, then bearer / API-key resolvers) and, on success, injects the
// resolved AuthUser so downstream handlers recover it with
// middleware.AuthUserFromContext — exactly as RequireAuth would.
//
// On failure it does what an MCP client needs and RequireAuth does not:
//
//   - sets WWW-Authenticate: Bearer resource_metadata="<origin>/.well-known/oauth-protected-resource"
//     so the client auto-discovers the authorization server (RFC 9728 §5.1), and
//   - answers application/json, so MCP/REST clients get a parseable body instead
//     of yauth's text/plain "Unauthorized".
//
// It also applies the same must-change-password gate RequireAuth applies: a
// cookie-session caller whose account still owes a password rotation gets 403
// with middleware.MustChangePasswordDetail. Machine callers (bearer, api-key,
// and org-scoped service-account keys) are never gated — must_change_password
// is a password concept, and
// middleware.MustRotatePassword encodes exactly that rule, so both stacks share
// one predicate and cannot drift. This matters because /mcp is normally mounted
// same-origin with the app's SPA, so a browser cookie resolves here too: without
// the gate, an admin holding an unrotated provisioned credential could drive the
// MCP tools while being correctly 403'd on every other route.
//
// Guard intentionally does not impose tenant/org policy — layer that in your
// own handler using the injected AuthUser. The must-change gate is not an
// exception to that boundary: it is credential state, not tenant policy — the
// same class of check RequireAuth already makes before any handler runs.
//
// Cross-site state changes on an ambient session cookie are refused with 403
// via the SAME predicate yauth's own routes use
// (middleware.RefuseCrossSiteWrite, read off the same Middleware handle):
// Sec-Fetch-Site / Origin are honored, safe methods and bearer/API-key callers
// pass, and the operator's server.cross_site_writes allow-list applies here
// exactly as on /admin/* — Guard cannot drift from the unsafe routes into its
// own CSRF hole. Checked after authentication (a bad credential is still a
// 401) and before the must-change gate, matching RequireAuth's order. CORS is
// deliberately NOT applied here: discovery stays on Mount's aliases; /mcp
// answers the client that presents a credential.
//
// It is the thin auth seam that makes the MCP endpoint discoverable; everything
// domain-specific stays yours.
func Guard(ya *yauth.YAuth, next http.Handler) http.Handler {
	mw := ya.Middleware()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		au, err := mw.ResolveAuth(r)
		if err != nil || au == nil {
			rmURL := externalOrigin(r) + "/.well-known/oauth-protected-resource"
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+rmURL+`"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":             "unauthorized",
				"error_description": "authentication required",
			})
			return
		}
		if mw.RefuseCrossSiteWrite(r, au) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":             "forbidden",
				"error_description": middleware.CrossSiteWriteDetail,
			})
			return
		}
		// Deliberately Guard's own application/json error shape rather than
		// yauth's problem+json: an MCP/REST client parses one body format from
		// this endpoint. The description is the shared
		// middleware.MustChangePasswordDetail string, so a client can match the
		// same condition here as on the rest of the API.
		if middleware.MustRotatePassword(au) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":             "forbidden",
				"error_description": middleware.MustChangePasswordDetail,
			})
			return
		}
		next.ServeHTTP(w, r.WithContext(middleware.WithAuthUser(r.Context(), au)))
	})
}

// RequireScope returns middleware that refuses, with 403 + WWW-Authenticate,
// any request whose resolved OAuth2 scope set lacks one of the named scopes.
// It reads the AuthUser Guard (or RequireAuth) injected into the request
// context, so it layers INSIDE Guard:
//
//	mux.Handle("/mcp", mcpauth.Guard(ya, mcpauth.RequireScope("mcp:invoke")(mcpHandler)))
//
// A request with no AuthUser in context is answered 401 with the same
// RFC 9728 WWW-Authenticate discovery challenge Guard emits, so a bare
// RequireScope (without Guard) still authenticates nothing by itself — pair
// it with Guard.
//
// Enforcement rides on domain.Principal.HasScope, and that is where the BASE
// IS NARROW — read this before relying on it:
//
//   - A NON-delegated credential (session cookie, first-party bearer token,
//     user-scoped or org-scoped API key) satisfies EVERY scope: it is the user
//     acting directly, and no consent screen ever narrowed it. RequireScope
//     therefore cannot constrain cookie callers at all — the CSRF gate in
//     Guard is their protection, not this.
//   - Only a DELEGATED credential (an OAuth2 access token issued to a third
//     party under a limited grant) carries a bounded scope set, and only those
//     callers are actually refused here.
//
// That matches the advertised RFC 9728 scope catalog honestly: Mount tells
// clients which scopes exist, and RequireScope enforces them exactly where a
// bounded grant exists to enforce. If a future credential type carries scopes
// on AuthUser.Principal any other way, HasScope is the single predicate to
// extend — this wrapper needs no change.
func RequireScope(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			au, ok := middleware.AuthUserFromContext(r.Context())
			if !ok || au == nil {
				rmURL := externalOrigin(r) + "/.well-known/oauth-protected-resource"
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+rmURL+`"`)
				writeJSON(w, http.StatusUnauthorized, map[string]string{
					"error":             "unauthorized",
					"error_description": "authentication required",
				})
				return
			}
			for _, s := range scopes {
				if au.Principal.HasScope(s) {
					continue
				}
				// RFC 6750 §3 insufficient_scope: the challenge names what
				// was needed so the client can re-authorize without guessing.
				w.Header().Set("WWW-Authenticate",
					`Bearer error="insufficient_scope" scope="`+strings.Join(scopes, " ")+`"`)
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error":             "insufficient_scope",
					"error_description": "insufficient_scope",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// originFor returns the canonical origin for the discovery documents: the
// configured PublicURL when set (spoofing-immune), otherwise the request Host.
func (c Config) originFor(r *http.Request) string {
	if c.PublicURL != "" {
		return strings.TrimRight(c.PublicURL, "/")
	}
	return externalOrigin(r)
}

// externalOrigin reconstructs the scheme://host the client actually reached,
// honoring X-Forwarded-Proto so the URLs are correct behind a TLS-terminating
// proxy (Traefik / Cloudflare), which is the common deployment.
func externalOrigin(r *http.Request) string {
	scheme := "https"
	if fwd := r.Header.Get("X-Forwarded-Proto"); fwd != "" {
		scheme = fwd
	} else if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
