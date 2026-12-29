package service

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"ofc-user-service/conf"
)

// TokenSigner: config checks, key loading, the access-token format, and
// every way Verify must reject a token.

func ed25519PEM(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), priv
}

func signerConfig(key string) conf.AuthConfig {
	return conf.AuthConfig{Issuer: "ofc-user-service", SigningKeyID: "key-1", AccessTokenTTLSeconds: 900, SigningPrivateKey: key}
}

func newTestSigner(t *testing.T, now time.Time) (*TokenSigner, ed25519.PrivateKey) {
	t.Helper()
	key, priv := ed25519PEM(t)
	s, err := NewTokenSigner(signerConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	return s, priv
}

func testSubject() AccessTokenSubject {
	return AccessTokenSubject{UserID: uuid.New(), TenantID: uuid.New(), SessionID: uuid.New(), RoleID: uuid.New()}
}

// ---- construction ----------------------------------------------------------

func TestNewTokenSigner_RejectsBadConfig(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}))

	cases := map[string]func(c *conf.AuthConfig){
		"no issuer":      func(c *conf.AuthConfig) { c.Issuer = "" },
		"no key id":      func(c *conf.AuthConfig) { c.SigningKeyID = "" },
		"zero ttl":       func(c *conf.AuthConfig) { c.AccessTokenTTLSeconds = 0 },
		"negative ttl":   func(c *conf.AuthConfig) { c.AccessTokenTTLSeconds = -1 },
		"not a PEM":      func(c *conf.AuthConfig) { c.SigningPrivateKey = "not-a-pem" },
		"not an Ed25519": func(c *conf.AuthConfig) { c.SigningPrivateKey = ecPEM },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := signerConfig("")
			mutate(&cfg)
			if s, err := NewTokenSigner(cfg); err == nil {
				t.Fatalf("want error, got signer %+v", s)
			}
		})
	}
}

func TestNewTokenSigner_LoadsConfiguredKey(t *testing.T) {
	key, priv := ed25519PEM(t)
	s, err := NewTokenSigner(signerConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	if !s.PublicKey().(ed25519.PublicKey).Equal(priv.Public()) {
		t.Fatal("public key must match the configured private key")
	}
	if s.ttl != 900*time.Second || s.keyID != "key-1" || s.issuer != "ofc-user-service" {
		t.Fatalf("signer %+v", s)
	}

	// Two signers from the same key verify each other's tokens (restarts,
	// several instances).
	other, err := NewTokenSigner(signerConfig(key))
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := s.SignAccess(testSubject())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Verify(tok); err != nil {
		t.Fatalf("same key must verify: %v", err)
	}
}

func TestNewTokenSigner_EmptyKeyGeneratesThrowawayKey(t *testing.T) {
	a, err := NewTokenSigner(signerConfig(""))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewTokenSigner(signerConfig(""))
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicKey().(ed25519.PublicKey).Equal(b.PublicKey()) {
		t.Fatal("each throwaway key must be new")
	}
	tok, _, err := a.SignAccess(testSubject())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Verify(tok); err == nil {
		t.Fatal("a token from another key must not verify")
	}
}

// ---- signing -------------------------------------------------------------

func TestSignAccess_Format(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 700_000_000, time.UTC)
	s, _ := newTestSigner(t, now)
	sub := testSubject()

	tok, expiresAt, err := s.SignAccess(sub)
	if err != nil {
		t.Fatal(err)
	}
	wantExp := now.Truncate(time.Second).Add(15 * time.Minute)
	if !expiresAt.Equal(wantExp) {
		t.Fatalf("expiresAt %s, want %s", expiresAt, wantExp)
	}

	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", tok)
	}
	var header map[string]any
	decodeSegment(t, parts[0], &header)
	if header["alg"] != "EdDSA" || header["kid"] != "key-1" || header["typ"] != "JWT" {
		t.Fatalf("header %v", header)
	}

	// Standard claim names on the wire (iss/sub/exp…), custom ones as documented.
	var claims map[string]any
	decodeSegment(t, parts[1], &claims)
	iat := float64(now.Truncate(time.Second).Unix())
	want := map[string]any{
		"iss": "ofc-user-service", "sub": sub.UserID.String(), "iat": iat, "nbf": iat, "exp": float64(wantExp.Unix()),
		"sp": sub.TenantID.String(), "sid": sub.SessionID.String(), "role": sub.RoleID.String(), "typ": AccessTokenType,
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("claim %q = %v, want %v", k, claims[k], v)
		}
	}
	if jti, _ := claims["jti"].(string); uuid.Validate(jti) != nil {
		t.Errorf("jti must be a uuid, got %v", claims["jti"])
	}
	for _, leaked := range []string{"phone", "phone_number", "email", "name"} {
		if _, ok := claims[leaked]; ok {
			t.Errorf("claim %q must not be in the token", leaked)
		}
	}
}

func TestSignAccess_UniqueTokenIDs(t *testing.T) {
	s, _ := newTestSigner(t, time.Now())
	sub := testSubject()
	a, _, _ := s.SignAccess(sub)
	b, _, _ := s.SignAccess(sub)
	if a == b {
		t.Fatal("two tokens for the same subject and second must differ (jti)")
	}
}

func decodeSegment(t *testing.T, seg string, v any) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

// ---- verification ----------------------------------------------------------

func TestVerify_RoundTrip(t *testing.T) {
	now := time.Now()
	s, _ := newTestSigner(t, now)
	sub := testSubject()
	tok, _, err := s.SignAccess(sub)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := s.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != sub.UserID.String() || claims.TenantID != sub.TenantID.String() ||
		claims.SessionID != sub.SessionID.String() || claims.RoleID != sub.RoleID.String() ||
		claims.TokenType != AccessTokenType || claims.Issuer != "ofc-user-service" {
		t.Fatalf("claims %+v", claims)
	}
}

func TestVerify_Expiry(t *testing.T) {
	issued := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	s, _ := newTestSigner(t, issued)
	tok, _, err := s.SignAccess(testSubject())
	if err != nil {
		t.Fatal(err)
	}

	s.now = func() time.Time { return issued.Add(15*time.Minute + 20*time.Second) }
	if _, err := s.Verify(tok); err != nil {
		t.Fatalf("within the 30 s leeway: %v", err)
	}
	s.now = func() time.Time { return issued.Add(15*time.Minute + 31*time.Second) }
	if _, err := s.Verify(tok); err == nil {
		t.Fatal("expired token must be rejected")
	}
	s.now = func() time.Time { return issued.Add(-time.Minute) }
	if _, err := s.Verify(tok); err == nil {
		t.Fatal("a token used before nbf/iat (beyond leeway) must be rejected")
	}
}

// signWith signs claims with an arbitrary method/key, for forged tokens.
func signWith(t *testing.T, method jwt.SigningMethod, key any, claims jwt.Claims) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func validClaims(now time.Time) AccessClaims {
	return AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "ofc-user-service", Subject: uuid.NewString(),
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		},
		TokenType: AccessTokenType,
	}
}

func TestVerify_RejectsForgedAndForeignTokens(t *testing.T) {
	now := time.Now()
	s, priv := newTestSigner(t, now)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)

	wrongIssuer := validClaims(now)
	wrongIssuer.Issuer = "someone-else"
	wrongType := validClaims(now)
	wrongType.TokenType = "REFRESH-TOKEN"
	noExp := validClaims(now)
	noExp.ExpiresAt = nil
	futureIat := validClaims(now)
	futureIat.IssuedAt = jwt.NewNumericDate(now.Add(time.Hour))
	futureIat.ExpiresAt = jwt.NewNumericDate(now.Add(2 * time.Hour))

	// alg "none" with the library's explicit opt-in constant.
	none := signWith(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, validClaims(now))
	// HS256 keyed with the public key bytes: classic algorithm confusion.
	hs := signWith(t, jwt.SigningMethodHS256, []byte(s.public), validClaims(now))

	valid := signWith(t, jwt.SigningMethodEdDSA, priv, validClaims(now))
	parts := strings.Split(valid, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"ofc-user-service","sub":"admin","typ":"ACCESS-TOKEN","exp":9999999999}`)) + "." + parts[2]

	cases := map[string]string{
		"other key":         signWith(t, jwt.SigningMethodEdDSA, otherKey, validClaims(now)),
		"wrong issuer":      signWith(t, jwt.SigningMethodEdDSA, priv, wrongIssuer),
		"not access token":  signWith(t, jwt.SigningMethodEdDSA, priv, wrongType),
		"no expiry":         signWith(t, jwt.SigningMethodEdDSA, priv, noExp),
		"issued in future":  signWith(t, jwt.SigningMethodEdDSA, priv, futureIat),
		"alg none":          none,
		"HS256 confusion":   hs,
		"tampered payload":  tampered,
		"garbage":           "not.a.token",
		"empty":             "",
		"signature removed": parts[0] + "." + parts[1] + ".",
	}
	if _, err := s.Verify(valid); err != nil {
		t.Fatalf("control token must verify: %v", err)
	}
	for name, tok := range cases {
		if claims, err := s.Verify(tok); err == nil {
			t.Errorf("%s: must be rejected, got %+v", name, claims)
		}
	}
}

// ---- opaque refresh tokens -------------------------------------------------

func TestOpaqueToken(t *testing.T) {
	tok, hash, err := newOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) != 32 {
		t.Fatalf("want 32 random bytes base64url, got %q (%v)", tok, err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(hash) || hash != hashOpaqueToken(tok) {
		t.Fatalf("want sha256 hex of the token, got %q", hash)
	}
	if hash == tok || strings.Contains(hash, tok) {
		t.Fatal("the stored hash must not contain the token")
	}
	tok2, hash2, _ := newOpaqueToken()
	if tok2 == tok || hash2 == hash {
		t.Fatal("tokens must be unique")
	}
	// Known vector: sha256("abc").
	if got := hashOpaqueToken("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256(abc) = %s", got)
	}
}
