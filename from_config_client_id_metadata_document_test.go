package yauth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	yauth "github.com/yackey-labs/yauth"
)

// advertisedMetadataDocumentSupport builds a server from fullConfig, with
// cimd_enabled set to enabled (nil leaves it out), and reads what its RFC 8414
// metadata says about client_id_metadata_document_supported.
func advertisedMetadataDocumentSupport(t *testing.T, enabled *bool) any {
	t.Helper()
	c := fullConfig(t)
	c.Plugins.OAuth2Server.CIMDEnabled = enabled
	ya, err := yauth.NewFromConfig(context.Background(), c)
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}
	srv := httptest.NewServer(ya.Router())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	return doc["client_id_metadata_document_supported"]
}

func TestNewFromConfig_ClientIDMetadataDocumentsOnUnlessTurnedOff(t *testing.T) {
	if got := advertisedMetadataDocumentSupport(t, nil); got != true {
		t.Errorf("cimd_enabled omitted: advertised %v, want true", got)
	}
	off := false
	if got := advertisedMetadataDocumentSupport(t, &off); got != nil {
		t.Errorf("cimd_enabled false: advertised %v, want absent", got)
	}
}
