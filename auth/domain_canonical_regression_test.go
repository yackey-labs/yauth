package auth

import "testing"

// TestCanonicalizeDomain_IsClosedAndIdempotent pins the two properties the
// formal-verification pass found false:
//
//   - a U+3002 (ideographic full stop) trailing a name used to leave a
//     trailing ASCII dot in the result ("a.a.。" -> "a.a."), violating the
//     documented postcondition and making the function non-idempotent;
//   - U+2135 ALEF SYMBOL used to map to an A-label that the same function
//     then rejected ("ℵA" -> "xn--a-zhc"), so the output was not a valid
//     input.
//
// A native test, not only the fuzz harness: the property is the contract
// every storage/lookup comparison depends on.
func TestCanonicalizeDomain_IsClosedAndIdempotent(t *testing.T) {
	cases := []struct {
		in    string
		want  string
		error bool
	}{
		{"a.a.。", "a.a", false},
		{"ℵA", "", true},
		{"ACME.com.", "acme.com", false},
		{"münchen.de", "xn--mnchen-3ya.de", false},
		{"MÜNCHEN.DE.", "xn--mnchen-3ya.de", false},
		{"my_corp.example", "my_corp.example", false},
		{"acme.com..", "", true},
		{".", "", true},
	}
	for _, tc := range cases {
		got, err := CanonicalizeDomain(tc.in)
		if tc.error {
			if err == nil {
				t.Errorf("CanonicalizeDomain(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("CanonicalizeDomain(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("CanonicalizeDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
		again, err := CanonicalizeDomain(got)
		if err != nil || again != got {
			t.Errorf("CanonicalizeDomain is not a fixed point at %q: %q (err %v), want %q", tc.in, again, err, got)
		}
	}
}
