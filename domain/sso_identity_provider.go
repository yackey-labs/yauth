package domain

import (
	"encoding/json"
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
	return strings.TrimRight(s, "/")
}

// SAMLIssuerKey is the issuer part of ExternalIdentity.Provider for a SAML
// connection: its IdP entity ID.
func SAMLIssuerKey(entityID string) string {
	return strings.TrimSpace(entityID)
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
