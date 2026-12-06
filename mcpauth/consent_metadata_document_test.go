package mcpauth_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/mcpauth"
	"github.com/yackey-labs/yauth/plugins/bearer"
	"github.com/yackey-labs/yauth/plugins/oauth2server"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

const selfPublishedClientID = "https://tools.example.com/mcp/client.json"

// publishedDocument serves one client metadata document in place of the
// internet.
type publishedDocument map[string]any

func (d publishedDocument) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	if req.URL.String() != selfPublishedClientID {
		rec.WriteHeader(http.StatusNotFound)
		return rec.Result(), nil
	}
	rec.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rec).Encode(map[string]any(d))
	return rec.Result(), nil
}

// renderConsentFor serves the HTML consent page for a client publishing doc
// and returns the page a signed-in user sees.
func renderConsentFor(t *testing.T, doc publishedDocument, redirect string) string {
	t.Helper()
	doc["client_id"] = selfPublishedClientID
	r := memrepo.New()
	ya, err := yauth.New(r, yauth.NewDefaultConfig()).
		WithJWTSecret([]byte("test-only-jwt-secret-please-change-32b")).
		WithPlugin(bearer.New(bearer.Config{})).
		WithPlugin(oauth2server.New(oauth2server.Config{
			Issuer: "http://idp.test", BasePath: "/api/auth",
			AccessTTL: 5 * time.Minute, AuthCodeTTL: time.Minute,
			CIMDHTTPClient: &http.Client{Transport: doc},
		})).
		Build()
	if err != nil {
		t.Fatalf("build yauth: %v", err)
	}
	cfg := mcpauth.ConsentConfig{Config: mcpauth.Config{AuthBasePath: "/api/auth", ConsentPath: "/authorize"}, AppName: "spacewombat"}
	mux := http.NewServeMux()
	mux.Handle("/api/auth/", http.StripPrefix("/api/auth", ya.Router()))
	mux.Handle("GET /authorize", mcpauth.HTMLConsentHandler(ya, cfg))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {selfPublishedClientID},
		"redirect_uri":          {redirect},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "yauth_session", Value: seedSession(t, r)})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("consent page: %v", err)
	}
	defer res.Body.Close() //nolint:errcheck
	page, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("consent page: %d %s", res.StatusCode, page)
	}
	return string(page)
}

func TestHTMLConsent_SelfPublishedClientShowsItsHost(t *testing.T) {
	page := renderConsentFor(t, publishedDocument{
		"client_name":   "Tools <b>Pro</b>",
		"redirect_uris": []string{"https://tools.example.com/callback"},
	}, "https://tools.example.com/callback")

	for _, want := range []string{"tools.example.com", "Self-published", "Tools &lt;b&gt;Pro&lt;/b&gt;"} {
		if !strings.Contains(page, want) {
			t.Errorf("consent page lacks %q", want)
		}
	}
	if strings.Contains(page, "<b>Pro</b>") {
		t.Error("the client's name was rendered as markup")
	}
	if strings.Contains(page, "localhost") {
		t.Error("an https client got the localhost warning")
	}
}

func TestHTMLConsent_WarnsWhenClientOnlyRedirectsToLocalhost(t *testing.T) {
	page := renderConsentFor(t, publishedDocument{
		"client_name":   "Desktop Tool",
		"redirect_uris": []string{"http://127.0.0.1/callback"},
	}, "http://127.0.0.1:49152/callback")

	if !strings.Contains(page, "localhost") || !strings.Contains(page, "cannot be verified") {
		t.Fatal("consent page does not warn about a localhost-only client")
	}
}

func TestAuthServerMetadataKeepsClientIDMetadataDocumentSupport(t *testing.T) {
	srv, _ := testServer(t, mcpauth.Config{AuthBasePath: "/api/auth", ConsentPath: "/authorize"})
	_, doc := getJSON(t, srv.URL+"/.well-known/oauth-authorization-server")
	if doc["client_id_metadata_document_supported"] != true {
		t.Fatalf("MCP clients are not told metadata documents work: %v", doc["client_id_metadata_document_supported"])
	}
}
