package safehttp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIsPrivateIP_JudgesZonedAddressWithoutItsZone(t *testing.T) {
	for _, addr := range []string{
		"::1%lo",
		"::1%1",
		"fe80::1%eth0",
		"fd00::1%eth0",
		"::ffff:127.0.0.1%lo",
		"64:ff9b::a9fe:a9fe%eth0",
		"2001:db8::1%eth0",
		"ff02::1%eth0",
	} {
		if !IsPrivateIP(addr) {
			t.Errorf("IsPrivateIP(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{"2001:4860:4860::8888%eth0", "2606:4700::1111"} {
		if IsPrivateIP(addr) {
			t.Errorf("IsPrivateIP(%q) = true, want false: a public address stays public whatever its zone", addr)
		}
	}
}

func TestIsAlwaysDeniedIP_JudgesZonedAddressWithoutItsZone(t *testing.T) {
	for _, addr := range []string{"fe80::1%eth0", "fe80::1%1", "64:ff9b::a9fe:a9fe%eth0", "::ffff:169.254.169.254%eth0"} {
		if !IsAlwaysDeniedIP(addr) {
			t.Errorf("IsAlwaysDeniedIP(%q) = false, want true", addr)
		}
	}
	if IsAlwaysDeniedIP("::1%lo") {
		t.Error(`IsAlwaysDeniedIP("::1%lo") = true, want false: loopback is for allow-private to decide`)
	}
}

func TestValidateDestinationURL_RefusesZonedNonPublicLiterals(t *testing.T) {
	for _, raw := range []string{
		"http://[::1%25lo]/",
		"http://[::1%25lo]:9200/_cluster/health",
		"http://[fe80::1%25eth0]/",
		"http://[64:ff9b::a9fe:a9fe%25eth0]/",
		"http://[2001:db8::1%25eth0]/",
		"http://[fd00::1%25eth0]/",
	} {
		if err := ValidateDestinationURL(raw, false); err == nil {
			t.Errorf("ValidateDestinationURL(%q, allowPrivate=false) = nil, want an error", raw)
		}
	}
	for _, raw := range []string{"http://[fe80::1%25eth0]/", "http://[64:ff9b::a9fe:a9fe%25eth0]/"} {
		if err := ValidateDestinationURL(raw, true); err == nil {
			t.Errorf("ValidateDestinationURL(%q, allowPrivate=true) = nil: the metadata floor must hold for zoned spellings", raw)
		}
	}
	if err := ValidateDestinationURL("http://[::1%25lo]:4318/v1/logs", true); err != nil {
		t.Errorf("allowPrivate must accept zoned loopback like plain loopback: %v", err)
	}
	if err := ValidateDestinationURL("https://[2001:4860:4860::8888]/ingest", false); err != nil {
		t.Errorf("public IPv6 literal refused: %v", err)
	}
}

func TestValidateDestinationHost_RefusesZonedNonPublicLiterals(t *testing.T) {
	if err := ValidateDestinationHost("::1%lo", false); err == nil {
		t.Error("zoned loopback syslog host accepted")
	}
	if err := ValidateDestinationHost("fe80::1%eth0", true); err == nil {
		t.Error("zoned link-local syslog host accepted with private destinations allowed")
	}
}

func TestDialContext_RefusesZonedLoopbackBeforeConnecting(t *testing.T) {
	dial := DialContext(defaultDialer())
	for _, addr := range []string{"[::1%lo]:80", "[fe80::1%eth0]:80"} {
		conn, err := dial(context.Background(), "tcp", addr)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("dial to %s succeeded", addr)
		}
		if !strings.Contains(err.Error(), "non-public") {
			t.Errorf("dial to %s was not refused by the guard: %v", addr, err)
		}
	}
}

func TestRefuseAlwaysDeniedAddress_SeesThroughZone(t *testing.T) {
	for _, address := range []string{"[fe80::1%lo]:80", "[64:ff9b::a9fe:a9fe%eth0]:443", "169.254.169.254:80"} {
		if err := refuseAlwaysDeniedAddress("tcp6", address, nil); err == nil {
			t.Errorf("connection to %s allowed with private destinations allowed", address)
		}
	}
	for _, address := range []string{"[::1%lo]:80", "10.0.0.1:443"} {
		if err := refuseAlwaysDeniedAddress("tcp6", address, nil); err != nil {
			t.Errorf("connection to %s refused: %v", address, err)
		}
	}
}

// listenOnIPv6Loopback serves a sentinel body on [::1], skipping when the host
// has no IPv6 loopback, so a refusal in the caller is the guard's and not a
// failed connect.
func listenOnIPv6Loopback(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback on this host: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("internal-only"))
	}))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func TestClient_RefusesZonedLoopbackDestination(t *testing.T) {
	port := listenOnIPv6Loopback(t)
	direct := &http.Client{Transport: directTransport(), Timeout: 3 * time.Second}
	if resp, err := direct.Get("http://[::1]:" + port + "/"); err != nil {
		t.Skipf("unguarded control request to [::1] failed, so a refusal would prove nothing: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	c := Client(false, 3*time.Second, 0)
	resp, err := c.Get("http://[::1%25lo]:" + port + "/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("zoned loopback request succeeded with status %d", resp.StatusCode)
	}
	if !strings.Contains(err.Error(), "safehttp:") {
		t.Errorf("zoned loopback request was not refused by the guard: %v", err)
	}
}

func TestClientAllowingPrivate_RefusesZonedLinkLocalDestination(t *testing.T) {
	listenOnIPv6Loopback(t)
	c := Client(true, 3*time.Second, 0)
	resp, err := c.Get("http://[fe80::1%25lo]/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("zoned link-local request succeeded with status %d", resp.StatusCode)
	}
	if !strings.Contains(err.Error(), "safehttp:") {
		t.Errorf("zoned link-local request was not refused by the guard: %v", err)
	}
}
