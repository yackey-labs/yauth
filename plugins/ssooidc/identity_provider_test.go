package ssooidc

import (
	"testing"

	"github.com/yackey-labs/yauth/domain"
)

func TestStoredConnectionNamesTheProviderItsLinksAreStoredUnder(t *testing.T) {
	var key [32]byte
	cfg := OidcConnectionConfig{DiscoveryURL: "https://login.example/tenant/.well-known/openid-configuration", ClientID: "rp", ClientSecret: "secret"}
	raw, err := marshalOidcConfig(key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn := domain.SsoConnection{Kind: domain.ConnectionKindOIDCClient, Config: raw}
	if got, want := conn.ExternalIdentityProvider(), "oidc:"+IssuerKeyFromDiscoveryURL(cfg.DiscoveryURL); got != want {
		t.Fatalf("ExternalIdentityProvider() = %q; the callback links under %q", got, want)
	}
}
