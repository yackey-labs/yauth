package oauth2server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/yackey-labs/yauth/domain"
)

func TestMetadataDocumentFetcher_RefusesToDialPrivateAddressesByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()

	// A host name that resolves to a private address passes the URL checks,
	// so the dialer is what must refuse it.
	p := New(Config{}).(*oauth2Plugin)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/client.json", nil)
	if res, err := p.cimd.http.Do(req); err == nil {
		_ = res.Body.Close()
		t.Fatalf("the default fetcher reached a loopback server: %d", res.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatal("the loopback server was called")
	}
}

func TestMetadataDocumentFetcher_ConfiguredClientStillDoesNotFollowRedirectsOrKeepCookies(t *testing.T) {
	jar := &noopJar{}
	p := New(Config{CIMDHTTPClient: &http.Client{Jar: jar, Timeout: time.Hour}}).(*oauth2Plugin)
	if p.cimd.http.Jar != nil {
		t.Fatal("the configured cookie jar was kept")
	}
	if p.cimd.http.CheckRedirect == nil || p.cimd.http.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("the configured client follows redirects")
	}
	if p.cimd.http.Timeout != defaultMetadataFetchTimeout {
		t.Fatalf("timeout %v, want the fetch timeout %v", p.cimd.http.Timeout, defaultMetadataFetchTimeout)
	}
}

type noopJar struct{}

func (*noopJar) SetCookies(*url.URL, []*http.Cookie) {}
func (*noopJar) Cookies(*url.URL) []*http.Cookie     { return nil }

func TestMetadataDocumentCache_LifetimeFollowsCacheControlWithinBounds(t *testing.T) {
	p := New(Config{CIMDMinCacheTTL: time.Minute, CIMDMaxCacheTTL: time.Hour, CIMDDefaultCacheTTL: 10 * time.Minute}).(*oauth2Plugin)
	cases := []struct {
		name         string
		cacheControl string
		age          string
		want         time.Duration
	}{
		{"no header uses the default", "", "", 10 * time.Minute},
		{"max-age is honoured", "public, max-age=1200", "", 20 * time.Minute},
		{"age is subtracted", "max-age=1200", "600", 10 * time.Minute},
		{"short max-age is raised to the minimum", "max-age=5", "", time.Minute},
		{"long max-age is cut to the maximum", "max-age=86400", "", time.Hour},
		{"no-store means the minimum", "no-store", "", time.Minute},
		{"no-cache means the minimum", "max-age=1200, no-cache", "", time.Minute},
		{"a malformed max-age is ignored", "max-age=soon", "", 10 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			if tc.cacheControl != "" {
				h.Set("Cache-Control", tc.cacheControl)
			}
			if tc.age != "" {
				h.Set("Age", tc.age)
			}
			if got := p.metadataCacheTTL(h); got != tc.want {
				t.Fatalf("lifetime %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMetadataDocumentHosts_WildcardMatchesSubdomainsOnly(t *testing.T) {
	patterns := []string{"*.example.com", "Tools.Example.ORG."}
	cases := map[string]bool{
		"app.example.com":    true,
		"a.b.example.com":    true,
		"example.com":        false,
		"evilexample.com":    false,
		"example.com.evil":   false,
		"tools.example.org":  true,
		"xtools.example.org": false,
	}
	for host, want := range cases {
		if got := hostMatchesAny(host, patterns); got != want {
			t.Errorf("hostMatchesAny(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestMetadataDocumentClientName_CannotLayOutTheConsentScreen(t *testing.T) {
	cases := map[string]string{
		"  Example App  ": "Example App",
		"Example\nApp":    "ExampleApp",
		"Exa\u202emple":   "Example",
		"\u200b\u200b":    "",
	}
	for in, want := range cases {
		if got := cleanClientName(in); got != want {
			t.Errorf("cleanClientName(%q) = %q, want %q", in, got, want)
		}
	}
	long := ""
	for range 300 {
		long += "x"
	}
	if got := []rune(cleanClientName(long)); len(got) != maxClientNameRunes {
		t.Errorf("a long name kept %d runes, want %d", len(got), maxClientNameRunes)
	}
}

func TestMetadataDocumentURL_ThisServersOwnIssuerIsRefused(t *testing.T) {
	p := New(Config{Issuer: "https://idp.example.com", BasePath: "/api/auth"}).(*oauth2Plugin)
	for _, id := range []string{"https://idp.example.com/api/auth", "https://idp.example.com/api/auth/"} {
		if p.validateClientIDURL(id) == nil {
			t.Errorf("%s was accepted as a client_id", id)
		}
	}
	if err := p.validateClientIDURL("https://idp.example.com/clients/cli.json"); err != nil {
		t.Errorf("a document hosted beside the issuer was refused: %v", err)
	}
}

func TestMetadataDocumentClientKeys_NeverFetchedFromAPrivateAddressEvenWhenRegisteredClientsMay(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer srv.Close()

	p := New(Config{AllowPrivateNetworkJWKSURI: true}).(*oauth2Plugin)
	uri := srv.URL + "/jwks.json"
	client := &domain.OAuth2Client{ClientID: "https://app.example.com/client.json", ClientIDMetadataDocument: true, JWKSURI: &uri}
	if _, err := p.resolveClientKeys(context.Background(), client); err == nil {
		t.Fatal("a metadata document client's keys were read from a loopback address")
	}
	if hits.Load() != 0 {
		t.Fatal("the loopback server was called")
	}
}

type blockingTransport struct{ release chan struct{} }

func (b blockingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case <-b.release:
	case <-r.Context().Done():
	}
	return nil, errors.New("no answer")
}

func TestMetadataDocumentClientKeys_CallerThatGivesUpDoesNotWaitForTheSharedFetch(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	p := New(Config{CIMDHTTPClient: &http.Client{Transport: blockingTransport{release}}, CIMDFetchTimeout: 3 * time.Second}).(*oauth2Plugin)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.fetchMetadataDocumentJWKS(ctx, "https://app.example.com/jwks.json"); err == nil {
		t.Fatal("a hanging jwks_uri gave keys")
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("the caller waited %v for a fetch it had given up on", waited)
	}
}

// slowKeySet serves a valid key set after delay, counting every fetch.
type slowKeySet struct {
	body    []byte
	delay   time.Duration
	fetches atomic.Int32
}

func (s *slowKeySet) RoundTrip(r *http.Request) (*http.Response, error) {
	s.fetches.Add(1)
	select {
	case <-time.After(s.delay):
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(s.body)),
		Request:    r,
	}, nil
}

func publicKeySetForTest(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.Import(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	body, _ := json.Marshal(set)
	return body
}

func TestMetadataDocumentClientKeys_FetchEveryCallerGaveUpOnIsStillCached(t *testing.T) {
	keys := &slowKeySet{body: publicKeySetForTest(t), delay: 100 * time.Millisecond}
	p := New(Config{CIMDHTTPClient: &http.Client{Transport: keys}, CIMDFetchTimeout: 3 * time.Second}).(*oauth2Plugin)
	uri := "https://app.example.com/jwks.json"
	client := &domain.OAuth2Client{ClientID: "https://app.example.com/client.json", ClientIDMetadataDocument: true, JWKSURI: &uri}

	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		if _, err := p.resolveClientKeys(ctx, client); err == nil {
			t.Fatal("a caller that gave up before the fetch finished got keys")
		}
		cancel()
	}
	time.Sleep(3 * keys.delay)
	for range 5 {
		if _, err := p.resolveClientKeys(context.Background(), client); err != nil {
			t.Fatalf("keys after the shared fetch finished: %v", err)
		}
	}
	if n := keys.fetches.Load(); n != 1 {
		t.Fatalf("the jwks_uri was fetched %d times, want 1", n)
	}
}

type panickingTransport struct{}

func (panickingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("key set reader blew up")
}

func TestMetadataDocumentClientKeys_PanicWhileFetchingIsAnUnreadableKeySet(t *testing.T) {
	p := New(Config{CIMDHTTPClient: &http.Client{Transport: panickingTransport{}}}).(*oauth2Plugin)

	_, err := p.fetchMetadataDocumentJWKS(context.Background(), "https://app.example.com/jwks.json")
	if err == nil || err.Error() != metadataDocumentKeysUnavailable {
		t.Fatalf("err = %v, want %q", err, metadataDocumentKeysUnavailable)
	}
	if held := len(p.cimd.keySlots); held != 0 {
		t.Fatalf("%d key fetch slots still held after the panic", held)
	}
}
