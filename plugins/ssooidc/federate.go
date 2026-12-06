package ssooidc

import (
	"context"
	"encoding/json"
	"fmt"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/yackey-labs/yauth/domain"
)

// Signer signs a JWT from claims (asymjwt.Signer satisfies it). Used to mint a
// software_statement so the RP can federate with NO admin credential.
type Signer interface {
	Sign(claims map[string]any) (string, error)
}

// SignSoftwareStatement builds an RFC 7591 software_statement: a short-lived JWT
// signed by the RP's own key, asserting its issuer + the client metadata it
// wants registered. A trusted-issuer IdP verifies it against the RP's JWKS and
// registers the client with no admin credential or shared secret.
//
// audience is the issuer the IdP's discovery document publishes; the IdP
// refuses a statement addressed to anyone else. Federate fills it in for you
// when given SignStatement. The statement is typed with
// token_use "software_statement" and carries a fresh jti, so the IdP can tell
// it from the RP's other tokens and registers at most one client with it.
// ttl defaults to 5 minutes; a yauth IdP refuses statements that expire more
// than 15 minutes ahead.
func SignSoftwareStatement(signer Signer, issuer, audience string, redirectURIs []string, clientName, scope string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := time.Now()
	return signer.Sign(map[string]any{
		"iss":           issuer,
		"sub":           issuer,
		"aud":           audience,
		"iat":           now.Unix(),
		"exp":           now.Add(ttl).Unix(),
		"jti":           uuid.NewString(),
		"token_use":     "software_statement",
		"redirect_uris": redirectURIs,
		"client_name":   clientName,
		"scope":         scope,
	})
}

// FederateInput describes a one-call federation to an upstream yauth/OIDC IdP.
type FederateInput struct {
	// DiscoveryURL is the IdP's OIDC discovery document.
	DiscoveryURL string
	// AdminAPIKey authorizes the dynamic client registration at the IdP
	// (sent as X-Api-Key). Optional when SoftwareStatement is set. In production
	// prefer a short-lived, single-use grant over a long-lived key.
	AdminAPIKey string
	// SoftwareStatement is a JWT signed by THIS app's key (see
	// SignSoftwareStatement). When the IdP trusts this app's issuer, it
	// authorizes confidential registration with no admin credential — the
	// easiest, zero-secret federation. Takes precedence over AdminAPIKey.
	SoftwareStatement string
	// SignStatement, when set, is called once the IdP's discovery document has
	// been read, with the issuer it publishes, and returns the
	// software_statement to send. Use it instead of SoftwareStatement when the
	// discovery URL does not reveal the issuer. The issuer must share the
	// discovery URL's origin. Takes precedence over SoftwareStatement.
	SignStatement func(idpIssuer string) (string, error)

	OrganizationID string
	ConnectionName string // local connection name (the IdP's name, shown in this app's admin)
	// ClientName is the name registered AT the IdP — i.e. THIS app's name, shown
	// in the IdP's app launcher. Defaults to ConnectionName when empty.
	ClientName string
	// InitiateLoginURI is this app's SP-initiated login URL (OIDC third-party
	// login). Set on the registered client so the IdP launcher's tile launches
	// straight into the SSO flow. e.g. https://app/api/auth/sso/login?org=...
	InitiateLoginURI       string
	RedirectURI            string // the RP's callback, e.g. https://app/api/auth/sso/callback
	Scopes                 []string
	JitProvisioningEnabled bool
	DefaultRoleOnJit       string
	GroupToRole            map[string]string

	HTTPClient *http.Client
}

// Federate makes this app a relying party of an upstream OIDC IdP in one call,
// with NO client_secret ever copy-pasted: it reads the IdP's discovery doc,
// dynamically registers a confidential client there (RFC 7591), and seeds the
// local SSO connection with the returned credentials (secret encrypted at rest).
//
// It is the easiest yauth→yauth path: the admin supplies the IdP URL + an admin
// credential; the secret is generated at the IdP and stored server-side.
func Federate(ctx context.Context, repo connectionRepo, key [32]byte, in FederateInput) (domain.SsoConnection, error) {
	hc := in.HTTPClient
	if hc == nil {
		// otelhttp transport so the W3C traceparent propagates to the IdP — the
		// DCR + discovery calls join the caller's trace.
		hc = &http.Client{Timeout: 15 * time.Second, Transport: otelhttp.NewTransport(http.DefaultTransport)}
	}
	scopes := in.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile", "groups"}
	}
	clientName := in.ClientName
	if clientName == "" {
		clientName = in.ConnectionName
	}

	// Idempotent: if this org already has a connection to this IdP, return it
	// instead of registering a second client. Safe to call on every boot.
	if existing, err := repo.ListSsoConnectionsByOrg(ctx, in.OrganizationID); err == nil {
		for _, c := range existing {
			if cfg, derr := unmarshalOidcConfig(key, c.Config); derr == nil && cfg.DiscoveryURL == in.DiscoveryURL {
				return *c, nil
			}
		}
	}

	doc, err := discoverRegistration(ctx, hc, in.DiscoveryURL)
	if err != nil {
		return domain.SsoConnection{}, err
	}
	stmt := in.SoftwareStatement
	if in.SignStatement != nil {
		if !sameOrigin(doc.Issuer, in.DiscoveryURL) {
			return domain.SsoConnection{}, fmt.Errorf("ssooidc: discovery issuer %q is not on the discovery URL's origin", doc.Issuer)
		}
		if stmt, err = in.SignStatement(doc.Issuer); err != nil {
			return domain.SsoConnection{}, fmt.Errorf("ssooidc: sign software_statement: %w", err)
		}
	}

	clientID, clientSecret, err := dynamicRegister(ctx, hc, doc.RegistrationEndpoint, in.AdminAPIKey, dcrRequest{
		ClientName:              clientName,
		RedirectURIs:            []string{in.RedirectURI},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "client_secret_basic",
		Scope:                   strings.Join(scopes, " "),
		InitiateLoginURI:        in.InitiateLoginURI,
		SoftwareStatement:       stmt,
	})
	if err != nil {
		return domain.SsoConnection{}, err
	}

	return SeedConnection(ctx, repo, key, SeedConnectionInput{
		OrganizationID:         in.OrganizationID,
		Name:                   in.ConnectionName,
		JitProvisioningEnabled: in.JitProvisioningEnabled,
		DefaultRoleOnJit:       in.DefaultRoleOnJit,
		OIDC: OidcConnectionConfig{
			DiscoveryURL: in.DiscoveryURL,
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Scopes:       scopes,
			// Keep standard claim defaults but carry the caller's group→role map.
			ClaimMappings: ClaimMappings{
				Email:       "email",
				DisplayName: "name",
				Groups:      "groups",
				GroupToRole: in.GroupToRole,
			},
		},
	})
}

type registrationDiscovery struct {
	Issuer               string `json:"issuer"`
	RegistrationEndpoint string `json:"registration_endpoint"`
}

func discoverRegistration(ctx context.Context, hc *http.Client, discoveryURL string) (registrationDiscovery, error) {
	var doc registrationDiscovery
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return doc, err
	}
	res, err := hc.Do(req)
	if err != nil {
		return doc, fmt.Errorf("ssooidc: fetch discovery: %w", err)
	}
	defer res.Body.Close() //nolint:errcheck
	if res.StatusCode != http.StatusOK {
		return doc, fmt.Errorf("ssooidc: discovery returned %d", res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		return doc, fmt.Errorf("ssooidc: decode discovery: %w", err)
	}
	if doc.RegistrationEndpoint == "" {
		return doc, fmt.Errorf("ssooidc: IdP advertises no registration_endpoint (enable DCR)")
	}
	return doc, nil
}

// sameOrigin reports whether a and b are absolute URLs with the same scheme
// and host, so a discovery document cannot name another server's issuer as
// the audience this app signs for.
func sameOrigin(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil || ua.Scheme == "" || ua.Host == "" {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

type dcrRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
	InitiateLoginURI        string   `json:"initiate_login_uri,omitempty"`
	SoftwareStatement       string   `json:"software_statement,omitempty"`
}

func dynamicRegister(ctx context.Context, hc *http.Client, endpoint, apiKey string, body dcrRequest) (clientID, clientSecret string, err error) {
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(raw)))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-Api-Key", apiKey)
	}
	res, err := hc.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("ssooidc: dynamic registration: %w", err)
	}
	defer res.Body.Close() //nolint:errcheck
	payload, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("ssooidc: dynamic registration returned %d: %s", res.StatusCode, strings.TrimSpace(string(payload)))
	}
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return "", "", fmt.Errorf("ssooidc: decode registration response: %w", err)
	}
	if out.ClientID == "" || out.ClientSecret == "" {
		return "", "", fmt.Errorf("ssooidc: registration returned no confidential client credentials (is confidential DCR enabled?)")
	}
	return out.ClientID, out.ClientSecret, nil
}
