package auditexport

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestVerifyHMACSignature_Int64Extremes pins the drift arithmetic: negating
// now-ts overflowed at MinInt64, leaving drift negative and accepting an
// out-of-window signature (with a valid HMAC over that timestamp).
func TestVerifyHMACSignature_AcceptsUppercaseHex(t *testing.T) {
	secret := "test-secret"
	body := []byte(`{"event":"x"}`)
	ts := time.Now().Unix()
	sig := strings.ToUpper(ComputeHMACSignature(secret, ts, body))
	if err := VerifyHMACSignature(secret, fmt.Sprintf("t=%d,v1=%s", ts, sig), body, time.Now(), time.Minute); err != nil {
		t.Fatalf("uppercase hex signature rejected: %v", err)
	}
}

func TestVerifyHMACSignature_Int64Extremes(t *testing.T) {
	secret := "test-secret"
	body := []byte(`{"event":"x"}`)
	cases := []struct {
		ts  int64
		now time.Time
	}{
		{-1 << 63, time.Unix(0, 0)},
		{0, time.Unix(-1<<63, 0)},
		{1<<63 - 1, time.Unix(-1<<63, 0)},
	}
	for _, tc := range cases {
		sig := ComputeHMACSignature(secret, tc.ts, body)
		header := fmt.Sprintf("t=%d,v1=%s", tc.ts, sig)
		err := VerifyHMACSignature(secret, header, body, tc.now, 5*time.Minute)
		if !errors.Is(err, ErrStaleSignature) {
			t.Errorf("ts=%d now=%d: err=%v, want ErrStaleSignature", tc.ts, tc.now.Unix(), err)
		}
	}
}
