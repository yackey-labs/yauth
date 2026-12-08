package yauthcfg

import (
	"cmp"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Validate walks the config and returns the first error encountered.
// A non-nil result means the config is unsuitable for NewFromConfig.
func (c *Config) Validate() error {
	switch c.Database.Driver {
	case "sqlite", "postgres", "mysql", "pgx", "memory", "mem":
	case "":
		return fmt.Errorf("database.driver is required (sqlite | postgres | mysql | pgx | memory)")
	default:
		return fmt.Errorf("database.driver %q is not supported (sqlite | postgres | mysql | pgx | memory)", c.Database.Driver)
	}
	// The in-memory backend (memrepo) is non-persistent and needs no DSN.
	if c.Database.Driver != "memory" && c.Database.Driver != "mem" && c.Database.DSN == "" {
		return fmt.Errorf("database.dsn is required")
	}

	if c.Session.TTL < 0 {
		return fmt.Errorf("session.ttl must be non-negative")
	}
	if c.Server.CORS.MaxAge < 0 {
		return fmt.Errorf("server.cors.max_age must be non-negative")
	}
	// A negative duration is invalid whether or not the plugin is enabled;
	// gating this on Enabled let `access_ttl: -1h` sit in the file until the
	// plugin was turned on.
	if c.Plugins.Bearer.AccessTTL < 0 || c.Plugins.Bearer.RefreshTTL < 0 {
		return fmt.Errorf("plugins.bearer access_ttl/refresh_ttl must be non-negative")
	}
	if c.Plugins.OAuth2Server.AccessTTL < 0 || c.Plugins.OAuth2Server.BackchannelLogoutTimeout < 0 ||
		c.Plugins.OAuth2Server.AuthorizationCodeTTL < 0 || c.Plugins.OAuth2Server.DeviceCodeTTL < 0 {
		return fmt.Errorf("plugins.oauth2_server TTL/timeout values must be non-negative")
	}
	if err := validateTrustedProxies(c.Server.TrustedProxies); err != nil {
		return err
	}
	if err := validateRateLimits(&c.RateLimit); err != nil {
		return err
	}
	// Cookie/CORS combinations that are unsafe or outright non-functional. See
	// security.go for why each of these rejects instead of warning.
	if err := c.validateSecurity(); err != nil {
		return err
	}
	if err := validateMailer(&c.Mailer); err != nil {
		return err
	}
	if css := c.Session.CookieSameSite; css != "" {
		switch css {
		case "lax", "strict", "none", "Lax", "Strict", "None":
		default:
			return fmt.Errorf("session.cookie_same_site %q invalid (lax | strict | none)", css)
		}
	}

	p := &c.Plugins
	if p.EmailPassword.Enabled && p.EmailPassword.MinPasswordLength < 0 {
		return fmt.Errorf("plugins.email_password.min_password_length must be non-negative")
	}
	if p.EmailPassword.BootstrapAdmin.Enabled && strings.TrimSpace(p.EmailPassword.BootstrapAdmin.Email) == "" {
		return fmt.Errorf("plugins.email_password.bootstrap_admin.email is required when bootstrap_admin is enabled")
	}
	if p.Bearer.Enabled {
		if p.Bearer.JWTSecretEnv == "" {
			return fmt.Errorf("plugins.bearer.jwt_secret_env is required when bearer is enabled")
		}
		// The secret's LENGTH is checked where the value is resolved
		// (from_config.go), since only the environment holds it.
		if p.Bearer.AccessTTL < 0 || p.Bearer.RefreshTTL < 0 {
			return fmt.Errorf("plugins.bearer access_ttl/refresh_ttl must be non-negative")
		}
	}
	if p.MFA.Enabled && p.MFA.EncryptionKeyEnv == "" {
		return fmt.Errorf("plugins.mfa.encryption_key_env is required when mfa is enabled")
	}
	if p.AsymJWT.Enabled {
		// Accept either case: the Go builder uses the JWS-canonical uppercase
		// ("RS256"/"ES256"), so authors who copy that into yaml shouldn't be
		// rejected for casing.
		switch strings.ToLower(p.AsymJWT.KeyType) {
		case "rs256", "es256":
		default:
			return fmt.Errorf("plugins.asym_jwt.key_type %q invalid (rs256 | es256)", p.AsymJWT.KeyType)
		}
		havePrivPath := p.AsymJWT.PrivateKeyPath != ""
		havePrivEnv := p.AsymJWT.PrivateKeyPEMEnv != ""
		havePubPath := p.AsymJWT.PublicKeyPath != ""
		havePubEnv := p.AsymJWT.PublicKeyPEMEnv != ""
		if havePrivPath && havePrivEnv {
			return fmt.Errorf("plugins.asym_jwt private_key_path and private_key_pem_env are mutually exclusive")
		}
		if havePubPath && havePubEnv {
			return fmt.Errorf("plugins.asym_jwt public_key_path and public_key_pem_env are mutually exclusive")
		}
		if !havePrivPath && !havePrivEnv {
			return fmt.Errorf("plugins.asym_jwt requires private_key_path or private_key_pem_env")
		}
		if !havePubPath && !havePubEnv {
			return fmt.Errorf("plugins.asym_jwt requires public_key_path or public_key_pem_env")
		}
	}
	if p.Passkey.Enabled && (p.Passkey.RPID == "" || p.Passkey.RPOrigin == "") {
		return fmt.Errorf("plugins.passkey requires rp_id and rp_origin")
	}
	if p.OAuth.Enabled && p.OAuth.EncryptionKeyEnv == "" {
		return fmt.Errorf("plugins.oauth.encryption_key_env is required when oauth is enabled")
	}
	if p.SSOOIDC.Enabled && p.SSOOIDC.EncryptionKeyEnv == "" {
		return fmt.Errorf("plugins.sso_oidc.encryption_key_env is required when sso_oidc is enabled")
	}
	// Named here as well as in each plugin's New so the operator sees the yaml
	// key, not a package prefix. Silently defaulting an unrecognised value
	// would turn "off" mistyped as "of" into an enforced binding.
	if err := validateLoginStateBinding("plugins.oauth.login_state_binding", p.OAuth.LoginStateBinding); err != nil {
		return err
	}
	if err := validateLoginStateBinding("plugins.sso_oidc.login_state_binding", p.SSOOIDC.LoginStateBinding); err != nil {
		return err
	}
	if p.OAuth2Server.Enabled {
		if p.OAuth2Server.AccessTTL < 0 || p.OAuth2Server.BackchannelLogoutTimeout < 0 ||
			p.OAuth2Server.AuthorizationCodeTTL < 0 || p.OAuth2Server.DeviceCodeTTL < 0 {
			return fmt.Errorf("plugins.oauth2_server TTL/timeout values must be non-negative")
		}
		if err := validateClientIDMetadataDocuments(p.OAuth2Server); err != nil {
			return err
		}
	}
	// oidc and oauth2_server are one IdP: their issuer / base_path must agree.
	// NewFromConfig shares a single resolved value across both, so a config that
	// sets them to conflicting values is a bug — reject it rather than silently
	// picking one. Setting only one (or neither, falling back to server.*) is fine.
	if p.OIDC.Enabled && p.OAuth2Server.Enabled {
		if p.OIDC.Issuer != "" && p.OAuth2Server.Issuer != "" && p.OIDC.Issuer != p.OAuth2Server.Issuer {
			return fmt.Errorf("plugins.oidc.issuer (%q) and plugins.oauth2_server.issuer (%q) must match — set only one (or server.base_url) and the other inherits it", p.OIDC.Issuer, p.OAuth2Server.Issuer)
		}
		if p.OIDC.BasePath != "" && p.OAuth2Server.BasePath != "" && p.OIDC.BasePath != p.OAuth2Server.BasePath {
			return fmt.Errorf("plugins.oidc.base_path (%q) and plugins.oauth2_server.base_path (%q) must match — set only one (or server.prefix)", p.OIDC.BasePath, p.OAuth2Server.BasePath)
		}
	}

	// scim is organization-scoped: its bearer credential is an org-scoped API key
	// minted via the organizations plugin, so scim without organizations cannot
	// authenticate any request.
	if p.SCIM.Enabled && !p.Organizations.Enabled {
		return fmt.Errorf("plugins.scim requires plugins.organizations (SCIM is organization-scoped)")
	}
	// organizations + scim mint and validate org-scoped API keys through the
	// api-key resolver, so the api_key plugin must be enabled to recognise them.
	if (p.Organizations.Enabled || p.SCIM.Enabled) && !p.APIKey.Enabled {
		return fmt.Errorf("plugins.organizations/scim require plugins.api_key (org-scoped keys validate through the api-key resolver)")
	}

	if c.Cache.Enabled {
		switch c.Cache.Provider {
		case "redis":
			if c.Cache.RedisAddr == "" {
				return fmt.Errorf("cache.redis_addr is required when cache.provider=redis")
			}
		case "":
			return fmt.Errorf("cache.provider is required when cache.enabled=true (redis)")
		default:
			return fmt.Errorf("cache.provider %q is not supported (redis)", c.Cache.Provider)
		}
	}

	return nil
}

// DeprecationWarnings returns advisories for deprecated config fields that are
// SET to a meaningful (non-zero) value. They are accepted for backward
// compatibility but ignored, so flag them rather than silently dropping intent.
// A zero/absent value (e.g. the `require_pkce: false` older scaffolds wrote)
// produces no warning. Surfaced by `yauth check`/`status` and at NewFromConfig
// startup; never fatal.
func (c *Config) DeprecationWarnings() []string {
	var w []string
	if c.Plugins.OAuth2Server.RequirePKCE {
		w = append(w, "plugins.oauth2_server.require_pkce is deprecated and ignored — PKCE (S256) is always enforced; remove it")
	}
	if c.Plugins.APIKey.HeaderName != "" {
		w = append(w, "plugins.api_key.header_name is deprecated and ignored — the credential header is always X-Api-Key; remove it")
	}
	if c.Plugins.Webhooks.DefaultSecretEnv != "" {
		w = append(w, "plugins.webhooks.default_secret_env is deprecated and ignored — webhook secrets are issued per-endpoint; remove it")
	}
	return w
}

// EnabledPlugins returns the names of plugins whose `enabled` flag is
// set, in the order NewFromConfig wires them. Useful for `yauth status`
// and `yauth check`.
func (c *Config) EnabledPlugins() []string {
	var out []string
	p := &c.Plugins
	if p.EmailPassword.Enabled {
		out = append(out, "email_password")
	}
	if p.Bearer.Enabled {
		out = append(out, "bearer")
	}
	if p.APIKey.Enabled {
		out = append(out, "api_key")
	}
	if p.MagicLink.Enabled {
		out = append(out, "magic_link")
	}
	if p.AccountLock.Enabled {
		out = append(out, "account_lock")
	}
	if p.Status.Enabled {
		out = append(out, "status")
	}
	if p.Admin.Enabled {
		out = append(out, "admin")
	}
	if p.MFA.Enabled {
		out = append(out, "mfa")
	}
	if p.Passkey.Enabled {
		out = append(out, "passkey")
	}
	if p.OAuth.Enabled {
		out = append(out, "oauth")
	}
	if p.Webhooks.Enabled {
		out = append(out, "webhooks")
	}
	if p.AsymJWT.Enabled {
		out = append(out, "asym_jwt")
	}
	if p.OIDC.Enabled {
		out = append(out, "oidc")
	}
	if p.OAuth2Server.Enabled {
		out = append(out, "oauth2_server")
	}
	if p.Organizations.Enabled {
		out = append(out, "organizations")
	}
	if p.SCIM.Enabled {
		out = append(out, "scim")
	}
	if p.SSOOIDC.Enabled {
		out = append(out, "sso_oidc")
	}
	if p.SSOSAML.Enabled {
		out = append(out, "sso_saml")
	}
	if p.AuditExport.Enabled {
		out = append(out, "audit_export")
	}
	return out
}

// ExpectedTables returns the table names a fully-migrated DB should
// contain for the enabled plugins. Currently the migrator creates all
// tables regardless of plugin set, so the baseline list is the same
// for any non-empty enabled plugin set; this function will tighten as
// migrations become per-plugin.
func (c *Config) ExpectedTables() []string {
	base := []string{
		"yauth_users",
		"yauth_sessions",
		"yauth_audit_log",
		"yauth_rate_limits",
		"yauth_revocations",
	}
	p := &c.Plugins
	if p.EmailPassword.Enabled {
		base = append(base,
			"yauth_passwords",
			"yauth_password_history",
			"yauth_email_verifications",
			"yauth_password_resets",
		)
	}
	if p.Bearer.Enabled {
		base = append(base, "yauth_refresh_tokens")
	}
	if p.APIKey.Enabled {
		base = append(base, "yauth_api_keys")
	}
	if p.MagicLink.Enabled {
		base = append(base, "yauth_magic_links")
	}
	if p.AccountLock.Enabled {
		base = append(base, "yauth_account_locks", "yauth_unlock_tokens")
	}
	if p.MFA.Enabled {
		base = append(base, "yauth_totp_secrets", "yauth_backup_codes", "yauth_challenges")
	}
	if p.Passkey.Enabled {
		base = append(base, "yauth_webauthn_credentials")
	}
	if p.OAuth.Enabled {
		base = append(base, "yauth_oauth_accounts", "yauth_oauth_states", "yauth_oidc_nonces")
	}
	if p.Webhooks.Enabled {
		base = append(base, "yauth_webhooks", "yauth_webhook_deliveries")
	}
	if p.OAuth2Server.Enabled {
		base = append(base,
			"yauth_oauth2_clients",
			"yauth_authorization_codes",
			"yauth_consents",
			"yauth_device_codes",
		)
	}
	// organizations brings the multi-tenant + group tables; scim operates over
	// those same tables (org-scoped users/groups) and adds none of its own.
	if p.Organizations.Enabled {
		base = append(base,
			"yauth_organizations",
			"yauth_memberships",
			"yauth_invitations",
			"yauth_groups",
			"yauth_group_members",
			"yauth_organization_domains",
			"yauth_organization_policies",
		)
	}
	return base
}

// validateTrustedProxies rejects a malformed server.trusted_proxies entry at
// load time. A typo must not silently degrade to the default policy: this
// list decides which peers may name the client IP that lands in every audit
// row, so "it looked applied but wasn't" is precisely the failure to avoid.
func validateTrustedProxies(specs []string) error {
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		switch strings.ToLower(s) {
		case "private", "all", "none":
			continue
		}
		if _, err := netip.ParsePrefix(s); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(s); err == nil {
			continue
		}
		return fmt.Errorf("server.trusted_proxies: %q is not an IP, a CIDR, or one of private|all|none", raw)
	}
	return nil
}

// validateMailer holds the two mailer rules that can be decided from the
// config alone, and no others. Everything else about the mailer (host/port
// required, `from` required, the *_env variables resolving) is owned by
// buildSMTPMailer / buildCloudflareMailer in from_config.go, which have the
// environment in hand and already carry the error text; duplicating it here
// would mean two wordings for one mistake.
//
// Neither rule can break a deployed config: tls_mode did not exist before
// this release, so nothing in the field can be carrying a value that trips
// either one. An EMPTY tls_mode must stay valid — `yauth init` encodes zero
// values and Load() runs Validate on the result.
func validateMailer(m *MailerConfig) error {
	mode := strings.ToLower(strings.TrimSpace(m.SMTP.TLSMode))
	switch mode {
	case "", "implicit", "starttls", "opportunistic", "none":
	default:
		return fmt.Errorf("mailer.smtp.tls_mode %q invalid (implicit | starttls | opportunistic | none)", m.SMTP.TLSMode)
	}
	// tls is the deprecated spelling of tls_mode: implicit. Any other pairing
	// is an operator saying two different things about the same connection,
	// and the one they get is whichever the resolution order happens to
	// prefer — exactly the ambiguity that produced this batch.
	if m.SMTP.TLS && mode != "" && mode != "implicit" {
		return fmt.Errorf("mailer.smtp.tls is deprecated and conflicts with tls_mode %q — remove tls and keep tls_mode, or use tls_mode: implicit instead of tls: true", m.SMTP.TLSMode)
	}
	return nil
}

// validateRateLimits rejects a negative max or window. A negative max would
// disable the limiter through the same code path as an explicit 0, which is
// almost certainly not what the operator meant to write.
func validateRateLimits(c *RateLimitConfig) error {
	for _, r := range []struct {
		name string
		rule RateLimitRule
	}{
		{"login", c.Login},
		{"register", c.Register},
		{"forgot_password", c.ForgotPassword},
		{"magic_link_send", c.MagicLinkSend},
		{"unlock_request", c.UnlockRequest},
		{"mfa_verify", c.MFAVerify},
		{"oauth_token", c.OAuthToken},
		{"oauth_introspect", c.OAuthIntrospect},
		{"oauth_device_verify", c.OAuthDeviceVerify},
	} {
		if r.rule.Max != nil && *r.rule.Max < 0 {
			return fmt.Errorf("rate_limit.%s.max must be non-negative (0 means no limit)", r.name)
		}
		if r.rule.Window < 0 {
			return fmt.Errorf("rate_limit.%s.window must be non-negative", r.name)
		}
	}
	return nil
}

// validateLoginStateBinding checks a plugins.*.login_state_binding value.
// yauthcfg is deliberately a dependency-free leaf, so the three modes are
// spelled out here rather than imported; auth.NormalizeLoginStateBinding is the
// authority and re-checks the same set when the plugin is constructed.
func validateLoginStateBinding(key, mode string) error {
	switch mode {
	case "", "auto", "required", "off":
		return nil
	}
	return fmt.Errorf("%s %q is not supported (auto | required | off)", key, mode)
}

// validateClientIDMetadataDocuments checks the cimd_* settings. The plugin would
// clamp an out-of-range value; refusing it here tells the operator their
// number was not used.
func validateClientIDMetadataDocuments(o OAuth2ServerPluginConfig) error {
	const key = "plugins.oauth2_server."
	switch {
	case o.CIMDMaxDocumentBytes < 0 || o.CIMDMaxDocumentBytes > 64*1024:
		return fmt.Errorf("%scimd_max_document_bytes must be between 0 and 65536", key)
	case o.CIMDFetchTimeout < 0 || o.CIMDFetchTimeout > 30*time.Second:
		return fmt.Errorf("%scimd_fetch_timeout must be between 0 and 30s", key)
	case o.CIMDMinCacheTTL < 0 || o.CIMDMaxCacheTTL < 0 || o.CIMDDefaultCacheTTL < 0:
		return fmt.Errorf("%scimd cache lifetimes must be non-negative", key)
	}
	// The plugin's defaults for the values left at 0, as the field docs say.
	minTTL, maxTTL := cmp.Or(o.CIMDMinCacheTTL, time.Minute), cmp.Or(o.CIMDMaxCacheTTL, 24*time.Hour)
	if minTTL > maxTTL {
		return fmt.Errorf("%scimd_min_cache_ttl (%s) must not exceed cimd_max_cache_ttl (%s; 0 means 24h)", key, minTTL, maxTTL)
	}
	if d := o.CIMDDefaultCacheTTL; d > 0 && (d < minTTL || d > maxTTL) {
		return fmt.Errorf("%scimd_default_cache_ttl (%s) must lie between cimd_min_cache_ttl (%s) and cimd_max_cache_ttl (%s)", key, d, minTTL, maxTTL)
	}
	for name, hosts := range map[string][]string{"cimd_allowed_hosts": o.CIMDAllowedHosts, "cimd_denied_hosts": o.CIMDDeniedHosts} {
		for _, h := range hosts {
			if !validHostPattern(h) {
				return fmt.Errorf("%s%s entry %q must be a host name or *.domain, with no scheme, port or path", key, name, h)
			}
		}
	}
	return nil
}

// validHostPattern accepts "example.com" or "*.example.com".
func validHostPattern(h string) bool {
	name := strings.TrimPrefix(h, "*.")
	if name == "" || strings.ContainsAny(name, "*:/?#@ ") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			return false
		}
	}
	return true
}
