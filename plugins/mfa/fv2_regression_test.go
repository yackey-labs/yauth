package mfa

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// TestValidateTOTPStep_RejectsEmptySecret pins the empty-key guard: a TOTP row
// whose ciphertext decrypts to "" is an empty HOTP key, so its codes are
// publicly computable and must never authenticate.
func TestValidateTOTPStep_RejectsEmptySecret(t *testing.T) {
	now := time.Now().UTC()
	opts := totp.ValidateOpts{Period: totpPeriod, Skew: 0, Digits: totpDigits, Algorithm: totpHashAlg}
	code, err := totp.GenerateCodeCustom("", now, opts)
	if err != nil {
		t.Fatalf("generate empty-secret code: %v", err)
	}
	if _, ok := validateTOTPStep(code, "", now); ok {
		t.Fatal("an empty TOTP secret accepted the publicly computable code")
	}
	if _, ok := validateTOTPStep(code, "   ", now); ok {
		t.Fatal("a blank TOTP secret accepted the publicly computable code")
	}
}
