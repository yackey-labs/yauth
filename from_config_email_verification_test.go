package yauth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yackey-labs/yauth/yauthcfg"
)

func TestServerRequireEmailVerificationParsesAndReachesYAuthConfig(t *testing.T) {
	if configToYAuthConfig(yauthcfg.Default()).RequireEmailVerification {
		t.Fatalf("default config requires email verification; it must stay opt-in")
	}

	path := filepath.Join(t.TempDir(), "yauth.yaml")
	body := []byte(`database:
  driver: sqlite
  dsn: "file::memory:?cache=shared"
server:
  require_email_verification: true
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := yauthcfg.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !configToYAuthConfig(cfg).RequireEmailVerification {
		t.Fatalf("server.require_email_verification did not reach YAuthConfig")
	}
}
