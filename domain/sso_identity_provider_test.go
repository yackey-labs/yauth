package domain

import "testing"

func TestExternalIdentityProviderIsTheKeyLinksAreStoredUnder(t *testing.T) {
	cases := []struct {
		name string
		conn SsoConnection
		want string
	}{
		{"oidc discovery url", SsoConnection{Kind: ConnectionKindOIDCClient, Config: []byte(`{"discovery_url":" https://idp.example/tenant/.well-known/openid-configuration "}`)}, "oidc:https://idp.example/tenant"},
		{"oidc trailing slash", SsoConnection{Kind: ConnectionKindOIDCClient, Config: []byte(`{"discovery_url":"https://idp.example/"}`)}, "oidc:https://idp.example"},
		{"saml entity id", SsoConnection{Kind: ConnectionKindSamlSP, Config: []byte(`{"idp_entity_id":" https://saml.example/ "}`)}, "saml:https://saml.example"},
		{"saml spelling variants", SsoConnection{Kind: ConnectionKindSamlSP, Config: []byte(`{"idp_entity_id":"https://SAML.Example:443/"}`)}, "saml:https://saml.example"},
		{"oidc default port", SsoConnection{Kind: ConnectionKindOIDCClient, Config: []byte(`{"discovery_url":"https://IDP.Example:443/tenant/"}`)}, "oidc:https://idp.example/tenant"},
		{"unreadable config", SsoConnection{Kind: ConnectionKindOIDCClient, Config: []byte(`not json`)}, ""},
		{"empty issuer", SsoConnection{Kind: ConnectionKindSamlSP, Config: []byte(`{}`)}, ""},
	}
	for _, tc := range cases {
		if got := tc.conn.ExternalIdentityProvider(); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}
