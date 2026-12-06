package safehttp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// trapProxyHits counts every request that reached the proxy named in this
// test binary's environment. A guarded request must never be one of them.
var trapProxyHits atomic.Int64

var trapProxyURL string

// TestMain points the proxy environment at a trap before any test runs.
// net/http reads the proxy variables once per process, so setting them inside
// a single test would be ignored whenever another test had already made a
// request.
func TestMain(m *testing.M) {
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		trapProxyHits.Add(1)
		_, _ = w.Write([]byte("iam-role-credentials"))
	}))
	trapProxyURL = trap.URL
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		_ = os.Setenv(name, trap.URL)
	}
	for _, name := range []string{"NO_PROXY", "no_proxy", "REQUEST_METHOD"} {
		_ = os.Unsetenv(name)
	}
	code := m.Run()
	trap.Close()
	os.Exit(code)
}

func TestClient_ChecksTheDestinationNotTheProxy(t *testing.T) {
	proxy, err := url.Parse(trapProxyURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, allowPrivate := range []bool{false, true} {
		before := trapProxyHits.Load()
		c := Client(allowPrivate, 3*time.Second, 0)
		resp, err := c.Get("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("allowPrivate=%v: metadata request succeeded with status %d", allowPrivate, resp.StatusCode)
		}
		if got := trapProxyHits.Load() - before; got != 0 {
			t.Errorf("allowPrivate=%v: the proxy received %d request(s)", allowPrivate, got)
		}
		if strings.Contains(err.Error(), "proxyconnect") || strings.Contains(err.Error(), proxy.Hostname()) {
			t.Errorf("allowPrivate=%v: the guard judged the proxy instead of the destination: %v", allowPrivate, err)
		}
		if !strings.Contains(err.Error(), "safehttp:") {
			t.Errorf("allowPrivate=%v: the request was not refused by the guard: %v", allowPrivate, err)
		}
	}
}

func TestTransport_DoesNotUseTheProxy(t *testing.T) {
	if Transport().Proxy != nil {
		t.Fatal("guarded transport routes through a proxy, which would dial the proxy instead of the checked destination")
	}
	before := trapProxyHits.Load()
	c := &http.Client{Transport: Transport(), Timeout: 3 * time.Second}
	resp, err := c.Get("http://169.254.169.254/latest/meta-data/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("metadata request succeeded with status %d", resp.StatusCode)
	}
	if got := trapProxyHits.Load() - before; got != 0 {
		t.Errorf("the proxy received %d request(s)", got)
	}
}
