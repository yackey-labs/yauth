package ssosaml

import (
	"testing"

	"github.com/yackey-labs/yauth/domain"
)

func TestStoredConnectionNamesTheProviderItsLinksAreStoredUnder(t *testing.T) {
	var key [32]byte
	cfg := baseSamlConfig()
	raw, err := marshalSamlConfig(key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn := domain.SsoConnection{Kind: domain.ConnectionKindSamlSP, Config: raw}
	if got, want := conn.ExternalIdentityProvider(), "saml:"+IssuerKeyFromEntityID(cfg.IdpEntityID); got != want {
		t.Fatalf("ExternalIdentityProvider() = %q; the ACS links under %q", got, want)
	}
}
