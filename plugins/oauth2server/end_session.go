package oauth2server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/yackey-labs/yauth/auth"
	"github.com/yackey-labs/yauth/domain"
	"github.com/yackey-labs/yauth/plugin"
	"github.com/yackey-labs/yauth/yautherr"
)

// handleEndSession implements the OIDC RP-Initiated Logout 1.0 end_session
// endpoint. It logs out the End-User's current browser session and, when a
// validated post_logout_redirect_uri is supplied, redirects back to the RP.
//
// Signing out is a state change any page can link to, so a signed-in user is
// only signed out at once when the request carries a valid id_token_hint for
// that same user (§2: the hint is how the RP shows it is acting for them).
// Without one, or with a hint that does not verify, the user is shown a
// confirmation page and signed out only when they submit it (§3: the OP
// "SHOULD ask the End-User whether to log out"). A hint naming a different
// user than the one signed in is refused outright. A hint counts only when
// it is an id_token from this issuer (isOwnIDToken). With no session there is
// nothing to protect: the request proceeds, but leaves cookies alone.
//
// Security: a post_logout_redirect_uri is honored ONLY when it exactly matches
// one registered for the client identified by id_token_hint (its aud) or the
// client_id parameter. An unrecognized URI is never redirected to — this is the
// open-redirect guard. If id_token_hint is present but its signature does not
// validate, no redirect is performed (RP-Initiated Logout 1.0 §2).
//
// Accepts both GET (query string) and POST (form body), per the spec.
func (p *oauth2Plugin) handleEndSession(host plugin.PluginHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeOAuthError(w, "invalid_request", "could not parse request")
			return
		}
		idTokenHint := r.Form.Get("id_token_hint")
		postLogoutRedirectURI := r.Form.Get("post_logout_redirect_uri")
		state := r.Form.Get("state")
		clientIDParam := r.Form.Get("client_id")

		// Identify the client (for redirect validation) and whether the hint
		// was cryptographically valid.
		var clientID, hintSubject string
		hintValid := true
		if idTokenHint != "" {
			claims, err := verifyIDTokenHint(host, idTokenHint)
			if err == nil && !p.isOwnIDToken(claims) {
				err = errors.New("id_token_hint is not an id_token from this issuer")
			}
			if err != nil {
				// A bad hint MUST NOT be trusted to authorize a redirect.
				hintValid = false
			} else {
				clientID, _ = claims["aud"].(string)
				hintSubject, _ = claims["sub"].(string)
			}
		}
		if clientID == "" && clientIDParam != "" {
			clientID = clientIDParam
		}
		dest, redirectErr := postLogoutDestination(r.Context(), host, postLogoutRedirectURI, state, hintValid, clientID)

		var rawSession string
		if c, err := r.Cookie(host.CookieName()); err == nil {
			rawSession = c.Value
		}
		var session *domain.Session
		if rawSession != "" {
			var err error
			session, err = host.Repo().GetSessionByTokenHash(r.Context(), auth.HashToken(rawSession))
			if err != nil && !errors.Is(err, yautherr.ErrNotFound) {
				writeOAuthError(w, "server_error", "session lookup failed")
				return
			}
		}
		if session != nil {
			switch {
			case idTokenHint != "" && hintValid:
				if hintSubject != session.UserID {
					writeOAuthError(w, "invalid_request", "id_token_hint was issued for a different user than the one signed in")
					return
				}
			case r.Method == http.MethodPost && constantTimeStringEq(r.PostForm.Get("confirm"), endSessionConfirmation(rawSession)):
			default:
				writeLogoutConfirmation(w, endSessionConfirmation(rawSession), r.Form, dest)
				return
			}
		}

		// Terminate the current browser session (instant local logout). This is
		// RP-Initiated Logout only — we do NOT fan out Back-Channel Logout here
		// (a sub-only logout_token would kill the user's other devices); BCL is
		// reserved for offboarding (suspend/ban/SCIM-deprovision).
		// The cookie is cleared only when the browser sent it. A cross-site
		// request that arrived without it (SameSite kept it back) must not
		// delete it either: browsers apply Set-Cookie on a top-level
		// navigation whatever its SameSite, so clearing it here would sign
		// the user out without the confirmation above.
		if rawSession != "" {
			_, _ = host.Repo().DeleteSession(r.Context(), auth.HashToken(rawSession))
			http.SetCookie(w, auth.ClearSessionCookie(endSessionCookieOptions(host, r)))
		}

		if redirectErr != nil {
			writeOAuthError(w, redirectErr.code, redirectErr.desc)
			return
		}
		if dest == "" {
			writeLoggedOut(w)
			return
		}
		http.Redirect(w, r, dest, http.StatusFound)
	}
}

// postLogoutDestination validates a requested post_logout_redirect_uri and
// returns where to send the browser after sign-out, with state echoed. Both
// results are empty when no redirect was requested.
func postLogoutDestination(ctx context.Context, host plugin.PluginHost, uri, state string, hintValid bool, clientID string) (string, *authErr) {
	if uri == "" {
		return "", nil
	}
	// A redirect was requested but the hint (if any) was invalid, or we
	// cannot identify the client → refuse to redirect (open-redirect guard).
	if !hintValid || clientID == "" {
		return "", &authErr{"invalid_request", "post_logout_redirect_uri requires a valid id_token_hint or client_id"}
	}
	client, err := host.Repo().GetOAuth2ClientByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, yautherr.ErrNotFound) {
			return "", &authErr{"invalid_request", "unknown client"}
		}
		return "", &authErr{"server_error", "lookup client"}
	}
	if !uriRegistered(decodeScopes(client.PostLogoutRedirectURIs), uri) {
		return "", &authErr{"invalid_request", "post_logout_redirect_uri not registered for client"}
	}
	if state == "" {
		return uri, nil
	}
	u, err := url.Parse(uri)
	if err != nil {
		return uri, nil
	}
	q := u.Query()
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// endSessionConfirmation is the value the confirmation form must post back.
// It is derived from the raw session cookie, which only the user's browser
// holds, so a page elsewhere cannot forge the confirming POST; and it is not
// the stored session hash, so the database does not hold it either.
func endSessionConfirmation(rawSession string) string {
	sum := sha256.Sum256([]byte("yauth end_session confirmation\x00" + rawSession))
	return hex.EncodeToString(sum[:])
}

var logoutConfirmationPage = template.Must(template.New("confirm").Parse(`<!doctype html><html><head><meta charset="utf-8"><title>Sign out?</title></head><body><form method="post"><p>Do you want to sign out?</p><input type="hidden" name="confirm" value="{{.Confirm}}">{{range .Carry}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}<button type="submit">Sign out</button></form></body></html>`))

// endSessionParams are the request parameters the confirmation form carries
// through to the confirming POST.
var endSessionParams = []string{"id_token_hint", "post_logout_redirect_uri", "state", "client_id"}

// writeLogoutConfirmation renders the page that asks the user to confirm
// sign-out. Its own Content-Security-Policy replaces the router default
// (see middleware.defaultCSP): the form must be allowed to post back here,
// and, when a validated redirect follows, browsers that check form-action on
// redirects must be allowed to land on the RP.
func writeLogoutConfirmation(w http.ResponseWriter, confirm string, form url.Values, dest string) {
	type field struct{ Name, Value string }
	data := struct {
		Confirm string
		Carry   []field
	}{Confirm: confirm}
	for _, name := range endSessionParams {
		if v := form.Get(name); v != "" {
			data.Carry = append(data.Carry, field{name, v})
		}
	}
	formAction := "'self'"
	if src := cspSource(dest); src != "" {
		formAction += " " + src
	}
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; default-src 'none'; base-uri 'none'; form-action "+formAction)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = logoutConfirmationPage.Execute(w, data)
}

// cspSource is the CSP source expression for dest: its origin for http(s),
// its scheme for anything else (a native app's custom scheme). It is empty
// when dest is empty or unparseable.
func cspSource(dest string) string {
	u, err := url.Parse(dest)
	if err != nil || u.Scheme == "" {
		return ""
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		if u.Host == "" || strings.ContainsAny(u.Host, " ;'") {
			return ""
		}
		return u.Scheme + "://" + u.Host
	}
	return u.Scheme + ":"
}

// uriRegistered reports whether candidate exactly matches one of the registered
// URIs. Exact string match (no normalization) is required by OIDC for
// redirect-URI comparison to avoid bypasses.
//
// The scheme guard is the same retroactive half applied at /oauth/authorize:
// post_logout_redirect_uris were unvalidated on both the create and the patch
// path until this commit, and this function's caller hands the result straight
// to http.Redirect. A stored `data:`/`javascript:` target would therefore have
// stayed a working script-execution sink. Only those schemes are refused here —
// see hasDangerousRedirectScheme.
func uriRegistered(registered []string, candidate string) bool {
	if hasDangerousRedirectScheme(candidate) {
		return false
	}
	for _, u := range registered {
		if u == candidate {
			return true
		}
	}
	return false
}

// writeLoggedOut renders a minimal HTML confirmation for a browser-facing
// logout with no redirect target.
//
// middleware.defaultCSP is written for this page: the markup below is fully
// self-contained (no script, style, link, img or form), which is what makes a
// `default-src 'none'` router-wide CSP free. If this page ever grows a
// subresource, narrow defaultCSP or set a Content-Security-Policy header here,
// as writeLogoutConfirmation does — the middleware only fills in headers a
// handler left unset, so a value written here wins.
func writeLoggedOut(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Logged out</title></head><body><p>You have been logged out.</p></body></html>"))
}

// endSessionCookieOptions mirrors the host cookie config so ClearSessionCookie
// produces a cookie the browser will treat as a delete of the session cookie.
func endSessionCookieOptions(host plugin.PluginHost, r *http.Request) auth.CookieOptions {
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
		MaxAge:   -1,
	}
}

// verifyIDTokenHint verifies an id_token_hint's signature against the OP's
// signing key while tolerating expiry — RP-Initiated Logout 1.0 §2 explicitly
// permits an expired id_token_hint. Returns the claims on a valid signature.
func verifyIDTokenHint(host plugin.PluginHost, raw string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	opts := []jwt.ParserOption{jwt.WithoutClaimsValidation()}
	var keyfunc jwt.Keyfunc
	if signer := host.JWTSigner(); signer != nil {
		opts = append(opts, jwt.WithValidMethods([]string{signer.Algo()}))
		pub, err := signerPublicKey(signer)
		if err != nil {
			return nil, err
		}
		keyfunc = func(*jwt.Token) (any, error) { return pub, nil }
	} else {
		secret := host.JWTSecret()
		if len(secret) == 0 {
			return nil, errors.New("no signer or HS256 secret to verify id_token_hint")
		}
		opts = append(opts, jwt.WithValidMethods([]string{"HS256"}))
		keyfunc = func(*jwt.Token) (any, error) { return secret, nil }
	}
	tok, err := jwt.NewParser(opts...).ParseWithClaims(raw, &claims, keyfunc)
	if err != nil {
		return nil, err
	}
	if !tok.Valid {
		return nil, errors.New("id_token_hint not valid")
	}
	return claims, nil
}

// isOwnIDToken reports whether verified hint claims are those of an id_token
// this server issued (signIDToken). Access tokens, logout tokens and the
// other JWTs signed with the same key name the user in sub too, so a valid
// signature alone does not make a token an id_token_hint: it must carry this
// issuer, a single audience, and neither the token_use marker every other
// token carries nor a logout token's events claim.
func (p *oauth2Plugin) isOwnIDToken(claims jwt.MapClaims) bool {
	if iss, _ := claims["iss"].(string); iss != p.cfg.Issuer {
		return false
	}
	if aud, _ := claims["aud"].(string); aud == "" {
		return false
	}
	if _, ok := claims["token_use"]; ok {
		return false
	}
	_, isLogoutToken := claims["events"]
	return !isLogoutToken
}

// signerPublicKey extracts the raw public key (e.g. *rsa.PublicKey) from the
// host signer's published JWKS, for expiry-tolerant verification.
func signerPublicKey(signer plugin.JWTSigner) (any, error) {
	jwksBytes, err := signer.PublicJWKS()
	if err != nil {
		return nil, err
	}
	set, err := jwk.Parse(jwksBytes)
	if err != nil {
		return nil, err
	}
	k, ok := set.Key(0)
	if !ok {
		return nil, errors.New("signer JWKS is empty")
	}
	var pub any
	if err := jwk.Export(k, &pub); err != nil {
		return nil, err
	}
	return pub, nil
}
