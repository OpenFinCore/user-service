package conf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const baseConfig = `{
  "postgreDataSource": {"addr": "127.0.0.1", "port": "5432", "database": "ofc", "user": "ofc_app", "password": "file-pw",
                        "adminUser": "postgres", "adminPassword": "file-admin-pw", "enableAutoMigrate": true},
  "otp": {"hashSecret": "dev-only-secret"},
  "auth": {"issuer": "ofc-user-service", "signingKeyId": "test"},
  "stage": "%s"
}`

func load(t *testing.T, stage string, env map[string]string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(strings.Replace(baseConfig, "%s", stage, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path, func(k string) string { return env[k] })
}

var prodEnv = map[string]string{
	"OFC_OTP_HASH_SECRET":          strings.Repeat("s", 32),
	"OFC_AUTH_SIGNING_PRIVATE_KEY": "pem",
	"OFC_DB_PASSWORD":              "env-pw",
	"OFC_DB_ADMIN_PASSWORD":        "env-admin-pw",
}

func TestLoad_DevelopmentAcceptsFileSecrets(t *testing.T) {
	c, err := load(t, "development", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsDevelopment() || c.OTP.HashSecret != "dev-only-secret" {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestLoad_MissingStageDefaultsToProduction(t *testing.T) {
	// No stage and no env secrets: must NOT silently run in development.
	if _, err := load(t, "", nil); err == nil || !strings.Contains(err.Error(), "OFC_OTP_HASH_SECRET") {
		t.Fatalf("want production validation error, got %v", err)
	}
	c, err := load(t, "", prodEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Stage != StageProduction || c.IsDevelopment() {
		t.Fatalf("want production, got %q", c.Stage)
	}
}

func TestLoad_ProductionRequiresEnvSecrets(t *testing.T) {
	for _, missing := range []string{"OFC_OTP_HASH_SECRET", "OFC_AUTH_SIGNING_PRIVATE_KEY", "OFC_DB_PASSWORD", "OFC_DB_ADMIN_PASSWORD"} {
		env := map[string]string{}
		for k, v := range prodEnv {
			if k != missing {
				env[k] = v
			}
		}
		if _, err := load(t, "production", env); err == nil || !strings.Contains(err.Error(), missing) {
			t.Fatalf("missing %s: want error naming it, got %v", missing, err)
		}
	}
}

func TestLoad_ProductionRejectsShortSecret(t *testing.T) {
	env := map[string]string{"OFC_OTP_HASH_SECRET": "short", "OFC_DB_PASSWORD": "x", "OFC_DB_ADMIN_PASSWORD": "y"}
	if _, err := load(t, "production", env); err == nil || !strings.Contains(err.Error(), "at least 32") {
		t.Fatalf("want short-secret error, got %v", err)
	}
}

func TestLoad_EnvOverridesFile(t *testing.T) {
	env := map[string]string{"OFC_STAGE": "development", "OFC_DB_HOST": "db.internal", "OFC_HTTP_TRUSTED_PROXIES": "10.0.0.0/8, 192.168.1.5"}
	c, err := load(t, "production", env)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsDevelopment() || c.PostDataSource.Addr != "db.internal" || len(c.HTTP.TrustedProxyPrefixes()) != 2 {
		t.Fatalf("env overrides not applied: %+v", c)
	}
}

func TestLoad_RejectsBadValues(t *testing.T) {
	cases := map[string]map[string]string{
		"stage":          {"OFC_STAGE": "prod"},
		"trustedProxies": {"OFC_STAGE": "development", "OFC_HTTP_TRUSTED_PROXIES": "not-an-ip"},
		"app role":       {"OFC_STAGE": "development", "OFC_DB_USER": "postgres"},
	}
	for want, env := range cases {
		if _, err := load(t, "development", env); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want error mentioning %q, got %v", want, err)
		}
	}
}

// ---- auth ------------------------------------------------------------------

// loadAuth loads a development config whose "auth" block is authJSON.
func loadAuth(t *testing.T, authJSON string, env map[string]string) (*Config, error) {
	t.Helper()
	cfg := strings.Replace(baseConfig, `"auth": {"issuer": "ofc-user-service", "signingKeyId": "test"}`, `"auth": `+authJSON, 1)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(strings.Replace(cfg, "%s", "development", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path, func(k string) string { return env[k] })
}

func TestLoad_AuthDefaults(t *testing.T) {
	c, err := loadAuth(t, `{"issuer": "iss", "signingKeyId": "kid"}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := c.Auth
	if a.AccessTokenTTLSeconds != 900 || a.SessionTTLSeconds != 30*24*3600 || a.RefreshTokenTTLSeconds != a.SessionTTLSeconds ||
		a.MaxFailedLogins != 5 || a.LockoutSeconds != 900 || a.SigningPrivateKey != "" {
		t.Fatalf("defaults %+v", a)
	}

	c, err = loadAuth(t, `{"issuer": "iss", "signingKeyId": "kid", "sessionTtlSeconds": 7200}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.RefreshTokenTTLSeconds != 7200 {
		t.Fatalf("refresh TTL defaults to the session TTL, got %d", c.Auth.RefreshTokenTTLSeconds)
	}
}

func TestLoad_AuthEnvOverrides(t *testing.T) {
	env := map[string]string{
		"OFC_AUTH_ISSUER":              "env-issuer",
		"OFC_AUTH_SIGNING_KEY_ID":      "env-kid",
		"OFC_AUTH_SIGNING_PRIVATE_KEY": `-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----`,
	}
	c, err := loadAuth(t, `{"issuer": "", "signingKeyId": ""}`, env)
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.Issuer != "env-issuer" || c.Auth.SigningKeyID != "env-kid" {
		t.Fatalf("env not applied: %+v", c.Auth)
	}
	if c.Auth.SigningPrivateKey != "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----" {
		t.Fatalf("literal \\n in the env key must become newlines, got %q", c.Auth.SigningPrivateKey)
	}
}

func TestLoad_AuthRejectsBadValues(t *testing.T) {
	cases := map[string]struct{ auth, want string }{
		"no issuer":         {`{"signingKeyId": "kid"}`, "auth.issuer"},
		"blank issuer":      {`{"issuer": "   ", "signingKeyId": "kid"}`, "auth.issuer"},
		"no key id":         {`{"issuer": "iss"}`, "auth.signingKeyId"},
		"access = session":  {`{"issuer": "iss", "signingKeyId": "kid", "accessTokenTtlSeconds": 3600, "sessionTtlSeconds": 3600}`, "accessTokenTtlSeconds"},
		"access > session":  {`{"issuer": "iss", "signingKeyId": "kid", "accessTokenTtlSeconds": 7200, "sessionTtlSeconds": 3600}`, "accessTokenTtlSeconds"},
		"refresh > session": {`{"issuer": "iss", "signingKeyId": "kid", "refreshTokenTtlSeconds": 7201, "sessionTtlSeconds": 7200}`, "refreshTokenTtlSeconds"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := loadAuth(t, tc.auth, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error mentioning %q, got %v", tc.want, err)
			}
		})
	}
	if _, err := loadAuth(t, `{"issuer": "iss", "signingKeyId": "kid", "refreshTokenTtlSeconds": 7200, "sessionTtlSeconds": 7200}`, nil); err != nil {
		t.Fatalf("refresh = session is allowed: %v", err)
	}
}

func TestLoad_ProductionIgnoresSigningKeyFromFile(t *testing.T) {
	env := map[string]string{}
	for k, v := range prodEnv {
		if k != "OFC_AUTH_SIGNING_PRIVATE_KEY" {
			env[k] = v
		}
	}
	cfg := strings.Replace(baseConfig, `"signingKeyId": "test"}`, `"signingKeyId": "test", "signingPrivateKey": "from-file"}`, 1)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(strings.Replace(cfg, "%s", "production", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "OFC_AUTH_SIGNING_PRIVATE_KEY") {
		t.Fatalf("a key in the committed file must not be accepted outside development, got %v", err)
	}
}
