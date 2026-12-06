package oidc_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/oauth2server"
	"github.com/yackey-labs/yauth/plugins/oidc"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

// bothMetadataDocuments serves an OP with the given oauth2-server config and
// returns its OIDC discovery and RFC 8414 metadata documents.
func bothMetadataDocuments(t *testing.T, cfg oauth2server.Config) (oidcDoc, oauthDoc map[string]any) {
	t.Helper()
	cfg.Issuer, cfg.BasePath = "http://idp.test", "/api/auth"
	cfg.AccessTTL, cfg.AuthCodeTTL = 5*time.Minute, time.Minute
	ya, err := yauth.New(memrepo.New(), yauth.NewDefaultConfig()).
		WithJWTSecret([]byte("test-only-jwt-secret-please-change-32b")).
		WithPlugin(bearer.New(bearer.Config{})).
		WithPlugin(oauth2server.New(cfg)).
		WithPlugin(oidc.New(oidc.Config{Issuer: "http://idp.test", BasePath: "/api/auth"})).
		Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return getJSONDoc(t, srv.URL, "/api/auth/.well-known/openid-configuration"),
		getJSONDoc(t, srv.URL, "/api/auth/.well-known/oauth-authorization-server")
}

func TestDiscovery_AdvertisesClientIDMetadataDocumentsLikeAuthServerMetadata(t *testing.T) {
	oidcDoc, oauthDoc := bothMetadataDocuments(t, oauth2server.Config{})
	const field = "client_id_metadata_document_supported"
	if oidcDoc[field] != true || oauthDoc[field] != true {
		t.Fatalf("%s: oidc=%v oauth=%v, want true in both", field, oidcDoc[field], oauthDoc[field])
	}
}

func TestDiscovery_OmitsClientIDMetadataDocumentsWhenTurnedOff(t *testing.T) {
	off := false
	oidcDoc, oauthDoc := bothMetadataDocuments(t, oauth2server.Config{CIMDEnabled: &off})
	const field = "client_id_metadata_document_supported"
	_, inOIDC := oidcDoc[field]
	_, inOAuth := oauthDoc[field]
	if inOIDC || inOAuth {
		t.Fatalf("%s advertised while off: oidc=%v oauth=%v", field, oidcDoc[field], oauthDoc[field])
	}
}
