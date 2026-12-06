package oauth2server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type deliveryResult struct {
	status int
	err    error
	log    string
}

// deliverTo runs one back-channel delivery to endpoint and reports what the
// delivery hook saw and what was logged.
func deliverTo(t *testing.T, cfg Config, endpoint string) deliveryResult {
	t.Helper()
	p := New(cfg).(*oauth2Plugin)
	var got deliveryResult
	bclDeliveryHook = func(_ string, status int, err error) { got.status, got.err = status, err }
	t.Cleanup(func() { bclDeliveryHook = nil })
	var logs bytes.Buffer
	p.deliverLogoutToken(slog.New(slog.NewTextHandler(&logs, nil)), endpoint, "rp-client", "logout-token")
	got.log = logs.String()
	return got
}

func TestBackchannelLogout_RefusesPrivateAddressesByDefault(t *testing.T) {
	var hits atomic.Int32
	rp := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer rp.Close()

	got := deliverTo(t, Config{}, rp.URL)
	if got.err == nil {
		t.Fatalf("delivery to a loopback logout URI succeeded with status %d", got.status)
	}
	if hits.Load() != 0 {
		t.Fatal("the loopback logout URI was called")
	}
}

func TestBackchannelLogout_PrivateAddressesNeedTheOptIn(t *testing.T) {
	var hits atomic.Int32
	rp := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer rp.Close()

	got := deliverTo(t, Config{AllowPrivateBackchannelLogoutURI: true}, rp.URL)
	if got.err != nil || got.status != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("opted-in delivery: status %d err %v hits %d", got.status, got.err, hits.Load())
	}
}

func TestBackchannelLogout_MetadataAddressRefusedEvenWithOptIn(t *testing.T) {
	got := deliverTo(t, Config{AllowPrivateBackchannelLogoutURI: true}, "http://169.254.169.254/latest/meta-data/")
	if got.err == nil {
		t.Fatalf("delivery to the instance metadata address went out with status %d", got.status)
	}
}

func TestBackchannelLogout_DoesNotFollowRedirects(t *testing.T) {
	var internalHits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { internalHits.Add(1) }))
	defer internal.Close()
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL, http.StatusTemporaryRedirect)
	}))
	defer rp.Close()

	got := deliverTo(t, Config{AllowPrivateBackchannelLogoutURI: true}, rp.URL)
	if got.status != http.StatusTemporaryRedirect || internalHits.Load() != 0 {
		t.Fatalf("redirect followed: status %d, internal hits %d", got.status, internalHits.Load())
	}
}

func TestBackchannelLogout_FailedDeliveryIsLogged(t *testing.T) {
	got := deliverTo(t, Config{}, "http://127.0.0.1:1/logout")
	if got.err == nil || !strings.Contains(got.log, "rp-client") {
		t.Fatalf("refused delivery logged %q, want a line naming the client", got.log)
	}
}

func TestBackchannelLogout_ErrorStatusIsLogged(t *testing.T) {
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer rp.Close()

	got := deliverTo(t, Config{AllowPrivateBackchannelLogoutURI: true}, rp.URL)
	if got.status != http.StatusInternalServerError || !strings.Contains(got.log, "rp-client") || !strings.Contains(got.log, "500") {
		t.Fatalf("delivery answered %d logged %q, want a line naming the client and the status", got.status, got.log)
	}
}

func TestBackchannelLogout_SuccessLogsNothing(t *testing.T) {
	rp := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer rp.Close()

	if got := deliverTo(t, Config{AllowPrivateBackchannelLogoutURI: true}, rp.URL); got.log != "" {
		t.Fatalf("successful delivery logged %q", got.log)
	}
}

func TestBackchannelLogout_OperatorClientIsUsedAsGiven(t *testing.T) {
	var hits atomic.Int32
	rp := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer rp.Close()

	// A plain client stands in for one routed through the operator's proxy:
	// its policy, not the default guard's, decides where delivery may go.
	got := deliverTo(t, Config{BackchannelLogoutHTTPClient: &http.Client{}}, rp.URL)
	if got.err != nil || hits.Load() != 1 {
		t.Fatalf("operator client not used: status %d err %v hits %d", got.status, got.err, hits.Load())
	}
}
