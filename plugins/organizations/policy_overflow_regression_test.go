package organizations

import (
	"encoding/json"
	"testing"
)

// TestBuildPolicyUpdate_RejectsOverflowingDurations pins the PATCH boundary.
// 9223372037 seconds wraps time.Duration negative (disabling the cap/idle
// check); MaxInt64 wraps to -1s. mfa_grace_period_days 106752 wraps too.
func TestBuildPolicyUpdate_RejectsOverflowingDurations(t *testing.T) {
	for _, raw := range []string{"9223372037", "9223372036854775807"} {
		_, msg := buildPolicyUpdate(patchOrgPolicyRequest{MaxSessionDurationSecs: json.RawMessage(raw)})
		if msg == "" {
			t.Errorf("max_session_duration_secs=%s was accepted", raw)
		}
		_, msg = buildPolicyUpdate(patchOrgPolicyRequest{IdleTimeoutSecs: json.RawMessage(raw)})
		if msg == "" {
			t.Errorf("idle_timeout_secs=%s was accepted", raw)
		}
	}
	days := int32(106752)
	if _, msg := buildPolicyUpdate(patchOrgPolicyRequest{MfaGracePeriodDays: &days}); msg == "" {
		t.Error("mfa_grace_period_days=106752 was accepted")
	}
	// The exact representable bound still passes.
	if _, msg := buildPolicyUpdate(patchOrgPolicyRequest{MaxSessionDurationSecs: json.RawMessage("9223372036")}); msg != "" {
		t.Errorf("the exact representable bound was refused: %s", msg)
	}
}
