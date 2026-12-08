package yauthcfg

import (
	"strings"
	"testing"
	"time"
)

// TestApplyEnvOverrides_RejectsOverflowAndUnknownNames pins the two env-layer
// defects: a 64-bit parse handed to an int32 field truncated mod 2^32, and an
// unknown YAUTH_* name was silently ignored.
func TestApplyEnvOverrides_RejectsOverflowAndUnknownNames(t *testing.T) {
	t.Run("int32 overflow", func(t *testing.T) {
		t.Setenv("YAUTH_PLUGINS_AUDIT_EXPORT_RETRY_MAX_ATTEMPTS", "2147483648")
		if err := applyEnvOverrides(&Config{}); err == nil {
			t.Fatal("accepted 2147483648 into an int32 field")
		}
	})
	t.Run("unknown name", func(t *testing.T) {
		t.Setenv("YAUTH_SERVER_READ_TIMEOUT", "5s")
		if err := applyEnvOverrides(&Config{}); err == nil {
			t.Fatal("accepted an env name with no matching config field")
		}
	})
}

// TestValidate_RejectsNegativeDurationsWhenDisabled pins the fail-closed
// validation: a negative TTL/CORS max-age is invalid regardless of whether the
// plugin is enabled.
func TestValidate_RejectsNegativeDurationsWhenDisabled(t *testing.T) {
	cfg := &Config{}
	cfg.Database.Driver = "memory"
	cfg.Plugins.Bearer.AccessTTL = -time.Hour
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "access_ttl") {
		t.Fatalf("negative bearer access_ttl accepted while disabled: %v", err)
	}
	cfg = &Config{}
	cfg.Database.Driver = "memory"
	cfg.Server.CORS.MaxAge = -time.Hour
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "max_age") {
		t.Fatalf("negative CORS max_age accepted: %v", err)
	}
}
