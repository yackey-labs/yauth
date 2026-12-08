package domain

import (
	"encoding/json"
	"net/url"
	"strings"
)

// OIDCIssuerKey is the issuer part of ExternalIdentity.Provider for an OIDC
// connection: its discovery URL without /.well-known/openid-configuration or
// a trailing slash. Two connections pointing at the same IdP share it.
func OIDCIssuerKey(discoveryURL string) string {
	s := strings.TrimSpace(discoveryURL)
	const wk = "/.well-known/openid-configuration"
	if idx := strings.Index(s, wk); idx >= 0 {
		s = s[:idx]
	}
	return canonicalIssuerKey(s)
}

// SAMLIssuerKey is the issuer part of ExternalIdentity.Provider for a SAML
// connection: its IdP entity ID.
func SAMLIssuerKey(entityID string) string {
	return canonicalIssuerKey(strings.TrimSpace(entityID))
}

// canonicalIssuerKey removes spelling differences that name the same issuer:
// scheme/host case, default ports, a trailing slash, and bracketed IPv6.
// Without it, https://IDP.example, https://idp.example:443 and
// https://idp.example/ create separate identity namespaces for one IdP, so
// the same person becomes several accounts instead of one link.
//
// MIGRATION: rows written before this canonicalisation may carry a
// non-canonical provider key (uppercase host, default port, or trailing
// slash). They remain readable by their old key but will not match a new
// connection's canonical key; a deployment upgrading across this change
// should re-link those users once (or backfill the provider column with the
// same canonicalisation).
func canonicalIssuerKey(s string) string {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return s
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		u.Host = host + ":" + port
	} else {
		u.Host = host
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return strings.TrimRight(u.String(), "/")
}

// ExternalIdentityProviderLegacy is the pre-canonicalisation provider key for
// c. Reads fall back to it so an ExternalIdentity row written before the
// issuer-key canonicalisation still matches; new writes use the canonical key.
func (c SsoConnection) ExternalIdentityProviderLegacy() string {
	var cfg struct {
		DiscoveryURL string `json:"discovery_url"`
		IdpEntityID  string `json:"idp_entity_id"`
	}
	if err := json.Unmarshal(c.Config, &cfg); err != nil {
		return ""
	}
	switch c.Kind {
	case ConnectionKindOIDCClient:
		s := strings.TrimSpace(cfg.DiscoveryURL)
		const wk = "/.well-known/openid-configuration"
		if idx := strings.Index(s, wk); idx >= 0 {
			s = s[:idx]
		}
		if key := strings.TrimRight(s, "/"); key != "" {
			return "oidc:" + key
		}
	case ConnectionKindSamlSP:
		if key := strings.TrimSpace(cfg.IdpEntityID); key != "" {
			return "saml:" + key
		}
	}
	return ""
}

// ExternalIdentityProviderCandidates returns the canonical provider key first
// and the legacy spelling second when they differ. Callers that read an
// existing link try each so an upgrade does not orphan pre-canonicalisation
// rows.
func (c SsoConnection) ExternalIdentityProviderCandidates() []string {
	canon := c.ExternalIdentityProvider()
	legacy := c.ExternalIdentityProviderLegacy()
	if canon == "" {
		if legacy == "" {
			return nil
		}
		return []string{legacy}
	}
	if legacy == "" || legacy == canon {
		return []string{canon}
	}
	return []string{canon, legacy}
}

// ExternalIdentityProvider is the ExternalIdentity.Provider that sign-ins
// through c are linked under, or "" when its Config cannot be read.
func (c SsoConnection) ExternalIdentityProvider() string {
	var cfg struct {
		DiscoveryURL string `json:"discovery_url"`
		IdpEntityID  string `json:"idp_entity_id"`
	}
	if err := json.Unmarshal(c.Config, &cfg); err != nil {
		return ""
	}
	switch c.Kind {
	case ConnectionKindOIDCClient:
		if key := OIDCIssuerKey(cfg.DiscoveryURL); key != "" {
			return "oidc:" + key
		}
	case ConnectionKindSamlSP:
		if key := SAMLIssuerKey(cfg.IdpEntityID); key != "" {
			return "saml:" + key
		}
	}
	return ""
}
