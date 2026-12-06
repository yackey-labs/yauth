package status_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	yauth "github.com/yackey-labs/yauth"
	"github.com/yackey-labs/yauth/plugins/emailpassword"
	"github.com/yackey-labs/yauth/plugins/status"
	"github.com/yackey-labs/yauth/repo/memrepo"
)

func TestConfig_ReportsTheEffectiveEmailVerificationRequirement(t *testing.T) {
	cases := []struct {
		name       string
		pluginFlag bool
		hostFlag   bool
		want       bool
	}{
		{"off", false, false, false},
		{"email-password flag", true, false, true},
		{"host flag", false, true, true},
		{"both", true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := yauth.NewDefaultConfig()
			cfg.RequireEmailVerification = tc.hostFlag
			ya, err := yauth.New(memrepo.New(), cfg).
				WithPlugin(emailpassword.New(emailpassword.Config{
					HIBPCheckSet:             true,
					RequireEmailVerification: tc.pluginFlag,
				})).
				WithPlugin(status.New()).
				Build()
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			srv := httptest.NewServer(ya.Router())
			defer srv.Close()

			res, err := http.Get(srv.URL + "/config")
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			defer res.Body.Close()
			var body struct {
				RequireEmailVerification bool `json:"require_email_verification"`
			}
			if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body.RequireEmailVerification != tc.want {
				t.Fatalf("require_email_verification = %v, want %v", body.RequireEmailVerification, tc.want)
			}
		})
	}
}
