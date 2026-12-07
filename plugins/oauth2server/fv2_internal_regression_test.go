package oauth2server

import (
	"strings"
	"testing"

	"github.com/yackey-labs/yauth/domain"
)

// TestAuthorizationDocumentChanged pins which metadata changes invalidate a
// user's consent. A display-name change must not; redirect/scope/grant/key
// changes must (the consent row is keyed on user+client, not the approved
// redirect target).
func TestAuthorizationDocumentChanged(t *testing.T) {
	base := &domain.OAuth2Client{
		ClientName:   ptr("Acme"),
		RedirectURIs: []byte(`["https://app.example/cb"]`),
		GrantTypes:   []byte(`["authorization_code"]`),
		Scopes:       []byte(`["openid"]`),
	}
	nameOnly := *base
	nameOnly.ClientName = ptr("Acme Renamed")
	if authorizationDocumentChanged(base, &nameOnly) {
		t.Fatal("a name-only change must not invalidate consent")
	}
	for name, mutate := range map[string]func(*domain.OAuth2Client){
		"redirect": func(c *domain.OAuth2Client) { c.RedirectURIs = []byte(`["https://evil.example/cb"]`) },
		"scopes":   func(c *domain.OAuth2Client) { c.Scopes = []byte(`["openid","email"]`) },
		"grants":   func(c *domain.OAuth2Client) { c.GrantTypes = []byte(`["client_credentials"]`) },
	} {
		changed := *base
		mutate(&changed)
		if !authorizationDocumentChanged(base, &changed) {
			t.Errorf("%s change did not invalidate consent", name)
		}
	}
}

// TestNormalizeClientName_RejectsConsentScreenInjection pins the rule shared by
// admin create/edit, metadata documents, and now anonymous DCR: no control or
// bidi formatting characters, at most 200 runes.
func TestNormalizeClientName_RejectsConsentScreenInjection(t *testing.T) {
	for _, name := range []string{
		"Acme\u202EelpmiS",
		"Acme\x00Bank",
		"Acme\nBank",
		strings.Repeat("a", maxClientNameRunes+1),
	} {
		if _, reason := normalizeClientName(&name); reason == "" {
			t.Errorf("normalizeClientName accepted %q", name)
		}
	}
	ok := "  Acme Bank  "
	got, reason := normalizeClientName(&ok)
	if reason != "" || got == nil || *got != "Acme Bank" {
		t.Fatalf("normalizeClientName(%q) = (%v,%q), want trimmed name", ok, got, reason)
	}
}

// TestDCRKeyMaterialReason pins the registration-integrity rule: a
// private_key_jwt client must carry a usable key source, or it is born dead.
func TestDCRKeyMaterialReason(t *testing.T) {
	s := func(v string) *string { return &v }
	cases := []struct {
		method, jwks, uri string
		wantErr           bool
	}{
		{"none", "", "", false},
		{"client_secret_basic", "", "", false},
		{"private_key_jwt", "", "", true},
		{"private_key_jwt", `{"keys":[]}`, "", true},
		{"private_key_jwt", "", "http://idp.example/jwks", true},
		{"private_key_jwt", "", "https://idp.example/jwks", false},
	}
	for _, tc := range cases {
		var jwks, uri *string
		if tc.jwks != "" {
			jwks = s(tc.jwks)
		}
		if tc.uri != "" {
			uri = s(tc.uri)
		}
		got := dcrKeyMaterialReason(tc.method, jwks, uri)
		if (got != "") != tc.wantErr {
			t.Errorf("dcrKeyMaterialReason(%q,%q,%q) = %q, wantErr=%v", tc.method, tc.jwks, tc.uri, got, tc.wantErr)
		}
	}
}

func ptr[T any](v T) *T { return &v }
