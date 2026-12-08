package ssooidc

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// TestDecodeIDTokenClaims_EmailVerifiedString pins the claim shapes: several
// IdPs emit the string "true"/"false" instead of a JSON boolean. Treating the
// string as false silently downgraded a verified address and left JIT users
// unverified.
func TestDecodeIDTokenClaims_EmailVerifiedString(t *testing.T) {
	cases := []struct {
		raw  any
		want bool
	}{
		{"true", true},
		{"TRUE", true},
		{"false", false},
		{true, true},
		{false, false},
	}
	for _, tc := range cases {
		got, err := decodeIDTokenClaims(jwt.MapClaims{"email_verified": tc.raw})
		if err != nil {
			t.Fatalf("decode %v: %v", tc.raw, err)
		}
		if got.EmailOK != tc.want {
			t.Errorf("email_verified=%v decoded to %v, want %v", tc.raw, got.EmailOK, tc.want)
		}
	}
}
