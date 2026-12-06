package oauth2server

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

type deliveryResult struct {
	status int
	err    error
}

// deliverTo runs one back-channel delivery to endpoint and reports what the
// delivery hook saw.
func deliverTo(t *testing.T, cfg Config, endpoint string) deliveryResult {
	t.Helper()
	p := New(cfg).(*oauth2Plugin)
	var got deliveryResult
	bclDeliveryHook = func(_ string, status int, err error) { got = deliveryResult{status, err} }
	t.Cleanup(func() { bclDeliveryHook = nil })
	p.deliverLogoutToken(endpoint, "client", "logout-token")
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
