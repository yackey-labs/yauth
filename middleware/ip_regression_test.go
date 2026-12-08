package middleware

import "testing"

// TestParseForwardedAddr_BracketedIPv6WithoutPort pins the spelling that used
// to be dropped: a proxy that writes "[2001:db8::5]" (no port) made every
// client collapse onto the proxy's own address, weakening IP binding and
// per-client rate limiting.
func TestParseForwardedAddr_BracketedIPv6WithoutPort(t *testing.T) {
	cases := []string{"[2001:db8::5]", "2001:db8::5", "[2001:db8::5]:8080"}
	for _, in := range cases {
		addr, ok := parseForwardedAddr(in)
		if !ok {
			t.Errorf("parseForwardedAddr(%q) rejected", in)
			continue
		}
		if got := addr.String(); got != "2001:db8::5" {
			t.Errorf("parseForwardedAddr(%q) = %q, want 2001:db8::5", in, got)
		}
	}
}
