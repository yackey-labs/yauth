// safehttp_test.go — unit coverage for the shared egress guard.
//
// Two of yauth's plugins (webhooks, audit-export) let a deployment admin
// choose, over the admin API, a URL the server will then connect to on every
// auth event. Before this package existed neither plugin ever called url.Parse
// on that string, so "http://169.254.169.254/latest/meta-data/iam/
// security-credentials/" was a valid webhook receiver and the response came
// back on the delivery/outbox route. The classification below is what stops
// that, so it is worth pinning directly rather than only through the plugins.
//
// The positive cases are as load-bearing as the refusals: a public address, an
// in-cluster HOSTNAME, and a plain http scheme must all survive, because those
// are the shapes real installs ship.
package safehttp

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestIsPrivateIP(t *testing.T) {
	private := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1", // IPv4-mapped loopback — the classic bypass
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254", // cloud instance metadata
		"0.0.0.0",
		// IPv6 unique-local (fc00::/7): every in-cluster IPv6 service. A
		// plain AAAA record is enough to steer a webhook/SSRF fetch inside
		// a dual-stack deployment.
		"fd00:dead:beef::10",
		"fc00::1",
		// IPv6 link-local (fe80::/10) as a bare literal.
		"fe80::1",
		// CGNAT (RFC 6598, 100.64.0.0/10): Oracle VCN, SaaS-mesh fabrics.
		"100.64.1.1",
		// Reserved/broadcast spaces that only exist as bypass targets.
		"255.255.255.255",
		// IPv4-mapped variants of the ranges above: To4() unwrapping must
		// apply to the classification, not just loopback.
		"::ffff:10.0.0.1",
		"::ffff:100.64.1.1",
	}
	for _, addr := range private {
		if !IsPrivateIP(addr) {
			t.Errorf("IsPrivateIP(%q) = false, want true", addr)
		}
	}
	// POSITIVE CONTROL: public addresses (and non-addresses) must not be
	// classified as private, or the guard refuses every real destination.
	for _, addr := range []string{"93.184.216.34", "8.8.8.8", "2606:4700::1111", "not-an-ip"} {
		if IsPrivateIP(addr) {
			t.Errorf("IsPrivateIP(%q) = true, want false", addr)
		}
	}
}

// TestIsAlwaysDeniedIP pins the floor under the allow-private escape hatch:
// an operator turns it on for an in-cluster collector, not for IMDS.
func TestIsAlwaysDeniedIP(t *testing.T) {
	for _, addr := range []string{"169.254.169.254", "169.254.0.1", "0.0.0.0", "fe80::1"} {
		if !IsAlwaysDeniedIP(addr) {
			t.Errorf("IsAlwaysDeniedIP(%q) = false, want true", addr)
		}
	}
	// The addresses a private-egress deployment actually needs stay allowed.
	for _, addr := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "93.184.216.34"} {
		if IsAlwaysDeniedIP(addr) {
			t.Errorf("IsAlwaysDeniedIP(%q) = true, want false", addr)
		}
	}
}

func TestValidateDestinationURL(t *testing.T) {
	refuse := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:9200/_cluster/health",
		"http://[::1]:9200/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:11211/_stats",
		"not-a-url-at-all",
		"https://",
	}
	for _, raw := range refuse {
		if err := ValidateDestinationURL(raw, false); err == nil {
			t.Errorf("ValidateDestinationURL(%q, allowPrivate=false) = nil, want an error", raw)
		}
	}

	// POSITIVE CONTROL: the shapes real installs ship. The in-cluster
	// hostname is the important one — resolving it here would refuse every
	// Kubernetes deployment, so a hostname is a dial-time question.
	accept := []string{
		"https://hooks.example.com/ingest",
		"http://otel-collector.observability.svc.cluster.local:4318/v1/logs",
		"https://siem.example.com/ingest?x=1",
	}
	for _, raw := range accept {
		if err := ValidateDestinationURL(raw, false); err != nil {
			t.Errorf("ValidateDestinationURL(%q, allowPrivate=false) = %v, want nil", raw, err)
		}
	}

	// With the knob on, a private literal is accepted — but link-local is
	// still refused, because that is not what the knob is for.
	if err := ValidateDestinationURL("http://127.0.0.1:4318/v1/logs", true); err != nil {
		t.Errorf("allowPrivate must accept loopback: %v", err)
	}
	if err := ValidateDestinationURL("http://169.254.169.254/", true); err == nil {
		t.Error("allowPrivate must NOT re-open the cloud metadata service")
	}
}

func TestValidateDestinationHost(t *testing.T) {
	if err := ValidateDestinationHost("169.254.169.254", false); err == nil {
		t.Error("link-local syslog host accepted")
	}
	if err := ValidateDestinationHost("", false); err == nil {
		t.Error("empty syslog host accepted")
	}
	// POSITIVE CONTROL: a sidecar hostname is the normal syslog shape.
	if err := ValidateDestinationHost("syslog-sidecar", false); err != nil {
		t.Errorf("sidecar hostname refused: %v", err)
	}
}

// TestClient_RedirectPolicyIndependentOfAllowPrivate pins the property that
// makes the redirect guard trustworthy: allowPrivate says where you may dial,
// never whether a 3xx is followed. If flipping the knob also disarmed
// CheckRedirect, the operators most likely to flip it would be the ones whose
// signed deliveries could be bounced off-host.
func TestClient_RedirectPolicyIndependentOfAllowPrivate(t *testing.T) {
	for _, allowPrivate := range []bool{false, true} {
		c := Client(allowPrivate, 7*time.Second, 0)
		if c.CheckRedirect == nil {
			t.Fatalf("allowPrivate=%v: CheckRedirect is nil — redirects would be followed", allowPrivate)
		}
		if err := c.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
			t.Errorf("allowPrivate=%v: maxRedirects=0 must stop at the 3xx, got %v", allowPrivate, err)
		}
		// The caller's timeout is used verbatim: callers size their context
		// budgets from it.
		if c.Timeout != 7*time.Second {
			t.Errorf("allowPrivate=%v: timeout was rewritten to %v", allowPrivate, c.Timeout)
		}
	}

	// A caller that genuinely needs discovery hops (issuer metadata) gets a
	// bounded number of them.
	c := Client(false, time.Second, 3)
	if err := c.CheckRedirect(nil, make([]*http.Request, 2)); err != nil {
		t.Errorf("hop 2 of 3 refused: %v", err)
	}
	if err := c.CheckRedirect(nil, make([]*http.Request, 3)); err == nil {
		t.Error("hop 3 of 3 allowed — the cap does not hold")
	}
}

func TestIsPrivateIP_RefusesSpecialUseRanges(t *testing.T) {
	refused := map[string]string{
		"NAT64 well-known prefix":           "64:ff9b::a9fe:a9fe",
		"NAT64 of a public IPv4":            "64:ff9b::808:808",
		"NAT64 local-use prefix":            "64:ff9b:1::a00:1",
		"6to4":                              "2002:c0a8:101::1",
		"6to4 relay anycast":                "192.88.99.1",
		"Teredo":                            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"IPv4 multicast":                    "224.0.0.251",
		"IPv4 multicast, top of range":      "239.255.255.250",
		"IPv6 multicast":                    "ff02::1",
		"IPv6 multicast, global scope":      "ff0e::1",
		"IPv4 benchmarking":                 "198.18.0.1",
		"IPv4 benchmarking, top of range":   "198.19.255.254",
		"IPv6 benchmarking":                 "2001:2::1",
		"IETF protocol assignments":         "192.0.0.170",
		"IPv4 documentation TEST-NET-1":     "192.0.2.10",
		"IPv4 documentation TEST-NET-2":     "198.51.100.10",
		"IPv4 documentation TEST-NET-3":     "203.0.113.10",
		"IPv6 documentation":                "2001:db8::1",
		"IPv6 documentation, newer prefix":  "3fff::1",
		"IPv4-mapped benchmarking":          "::ffff:198.18.0.1",
		"IPv4-mapped IETF protocol address": "::ffff:192.0.0.8",
	}
	for name, addr := range refused {
		if !IsPrivateIP(addr) {
			t.Errorf("%s: IsPrivateIP(%q) = false, want true", name, addr)
		}
		host := addr
		if strings.Contains(addr, ":") {
			host = "[" + addr + "]"
		}
		if err := ValidateDestinationURL("http://"+host+"/", false); err == nil {
			t.Errorf("%s: ValidateDestinationURL accepted literal %s", name, addr)
		}
	}

	for _, addr := range []string{
		"198.20.0.1",
		"198.17.255.254",
		"192.0.1.1",
		"192.0.3.1",
		"203.0.114.1",
		"223.5.5.5",
		"2003::1",
		"2001:4860:4860::8888",
		"2001:1::1",
		"2001:db9::1",
		"3fff:1000::1",
		"64:ff9a::1",
	} {
		if IsPrivateIP(addr) {
			t.Errorf("public neighbour of a special-use range: IsPrivateIP(%q) = true, want false", addr)
		}
	}
}

func TestDialContext_RefusesNAT64BeforeConnecting(t *testing.T) {
	dial := DialContext(defaultDialer())
	_, err := dial(context.Background(), "tcp", "[64:ff9b::a9fe:a9fe]:80")
	if err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("dial to a NAT64 address was not refused by the guard: %v", err)
	}
}

// TestIsAlwaysDeniedIP_SeesMetadataThroughNAT64 pins the floor when the
// metadata address is spelled as a NAT64 address: a deployment with private
// destinations allowed and a NAT64 gateway would otherwise translate it
// straight back to 169.254.169.254.
func TestIsAlwaysDeniedIP_SeesMetadataThroughNAT64(t *testing.T) {
	for _, addr := range []string{"64:ff9b::a9fe:a9fe", "64:ff9b::169.254.169.254", "64:ff9b:1::a9fe:a9fe", "64:ff9b::0.0.0.0"} {
		if !IsAlwaysDeniedIP(addr) {
			t.Errorf("IsAlwaysDeniedIP(%q) = false, want true", addr)
		}
	}
	for _, addr := range []string{"64:ff9b::808:808", "64:ff9b::a00:1"} {
		if IsAlwaysDeniedIP(addr) {
			t.Errorf("IsAlwaysDeniedIP(%q) = true, want false: NAT64 of a non-metadata IPv4 is for allow-private to decide", addr)
		}
	}
}

// TestIsAlwaysDeniedIP_SeesMetadataThroughEveryLocalUseNAT64Layout pins the
// floor for a local-use NAT64 prefix shorter than /96: RFC 6052 places the
// IPv4 address at a different offset for each prefix length, and the guard
// cannot know which one the gateway was configured with.
func TestIsAlwaysDeniedIP_SeesMetadataThroughEveryLocalUseNAT64Layout(t *testing.T) {
	for layout, addr := range map[string]string{
		"/48": "64:ff9b:1:a9fe:a9:fe00:808:808",
		"/56": "64:ff9b:1:a9:fe:a9fe:808:808",
		"/64": "64:ff9b:1:0:a9:fea9:fe00:808",
		"/96": "64:ff9b:1::a9fe:a9fe",
	} {
		if !IsAlwaysDeniedIP(addr) {
			t.Errorf("%s layout: IsAlwaysDeniedIP(%q) = false, want true", layout, addr)
		}
		if err := ValidateDestinationURL("http://["+addr+"]/", true); err == nil {
			t.Errorf("%s layout: ValidateDestinationURL(%q, allowPrivate=true) accepted the metadata service", layout, addr)
		}
	}
	for _, addr := range []string{
		"64:ff9b:1::a00:1",
		"64:ff9b:1:1::808:808",
		"64:ff9b:1:ffff::a00:1",
		"64:ff9b:1:808:8:800::",
		"64:ff9b:1:8:8:808::",
		"64:ff9b:1:0:8:808:800:0",
	} {
		if IsAlwaysDeniedIP(addr) {
			t.Errorf("IsAlwaysDeniedIP(%q) = true, want false: an ordinary local-use NAT64 address is for allow-private to decide", addr)
		}
	}
}

// TestIsAlwaysDeniedIP_RefusesLocalUseNAT64UnspecifiedOnlyWhenEveryLayoutAgrees
// pins the unspecified floor for the local-use prefix: the zero subnet and
// suffix bits of an ordinary address read as 0.x.x.x in some other layout, so
// only an address that reads as 0.0.0.0/8 in every layout is refused.
func TestIsAlwaysDeniedIP_RefusesLocalUseNAT64UnspecifiedOnlyWhenEveryLayoutAgrees(t *testing.T) {
	for _, addr := range []string{"64:ff9b:1::", "64:ff9b:1::1", "64:ff9b:1:0:0:1::"} {
		if !IsAlwaysDeniedIP(addr) {
			t.Errorf("IsAlwaysDeniedIP(%q) = false, want true: every layout reads it as 0.0.0.0/8", addr)
		}
	}
	if IsAlwaysDeniedIP("64:ff9b:1:808:8:800::") {
		t.Error("an ordinary /48-layout address is refused because its /96 reading is 0.0.0.0")
	}
}

func TestValidateDestinationURL_NamesNAT64RefusalAccurately(t *testing.T) {
	err := ValidateDestinationURL("http://[64:ff9b::a9fe:a9fe]/", true)
	if err == nil {
		t.Fatal("NAT64 spelling of the metadata service accepted with private destinations allowed")
	}
	if strings.Contains(err.Error(), "is a link-local address") {
		t.Errorf("a NAT64 address is reported as link-local: %v", err)
	}
	if !strings.Contains(err.Error(), "NAT64") {
		t.Errorf("refusal does not say the address is NAT64: %v", err)
	}
}
