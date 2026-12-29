package service

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"ofc-user-service/conf"
)

const AccessTokenType = "ACCESS-TOKEN"

type AccessClaims struct {
	jwt.RegisteredClaims        // iss, sub (user id), iat, nbf, exp, jti
	TenantID             string `json:"sp"`
	SessionID            string `json:"sid"`
	RoleID               string `json:"role"`
	TokenType            string `json:"typ"`
}

// AccessTokenSubject is who an access token is issued to.
type AccessTokenSubject struct {
	UserID    uuid.UUID
	TenantID  uuid.UUID
	SessionID uuid.UUID
	RoleID    uuid.UUID
}

type TokenSigner struct {
	private ed25519.PrivateKey
	public  ed25519.PublicKey
	keyID   string
	issuer  string
	ttl     time.Duration
	now     func() time.Time
}

func NewTokenSigner(cfg conf.AuthConfig) (*TokenSigner, error) {
	if cfg.Issuer == "" || cfg.SigningKeyID == "" {
		return nil, errors.New("token signer: issuer and signing key id are required")
	}
	if cfg.AccessTokenTTLSeconds <= 0 {
		return nil, errors.New("token signer: access token ttl must be positive")
	}
	var private ed25519.PrivateKey
	if cfg.SigningPrivateKey == "" {
		_, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("token signer: generating key: %w", err)
		}
		private = generated
	} else {
		key, err := jwt.ParseEdPrivateKeyFromPEM([]byte(cfg.SigningPrivateKey))
		if err != nil {
			return nil, fmt.Errorf("token signer: parsing signing key: %w", err)
		}
		edKey, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("token signer: signing key is not an Ed25519 private key")
		}
		private = edKey
	}
	return &TokenSigner{
		private: private,
		public:  private.Public().(ed25519.PublicKey),
		keyID:   cfg.SigningKeyID,
		issuer:  cfg.Issuer,
		ttl:     time.Duration(cfg.AccessTokenTTLSeconds) * time.Second,
		now:     time.Now,
	}, nil
}

func (t *TokenSigner) PublicKey() crypto.PublicKey { return t.public }

func (t *TokenSigner) SignAccess(sub AccessTokenSubject) (string, time.Time, error) {
	now := t.now().UTC().Truncate(time.Second)
	expiresAt := now.Add(t.ttl)
	claims := AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    t.issuer,
			Subject:   sub.UserID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        uuid.NewString(),
		},
		TenantID:  sub.TenantID.String(),
		SessionID: sub.SessionID.String(),
		RoleID:    sub.RoleID.String(),
		TokenType: AccessTokenType,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = t.keyID
	signed, err := token.SignedString(t.private)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, expiresAt, nil
}

func (t *TokenSigner) Verify(raw string) (*AccessClaims, error) {
	var claims AccessClaims
	_, err := jwt.ParseWithClaims(raw, &claims, func(*jwt.Token) (any, error) { return t.public, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(t.issuer),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(30*time.Second),
		jwt.WithTimeFunc(t.now),
	)
	if err != nil {
		return nil, err
	}
	if claims.TokenType != AccessTokenType {
		return nil, errors.New("token signer: not an access token")
	}
	return &claims, nil
}

func newOpaqueToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, hashOpaqueToken(token), nil
}

func hashOpaqueToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
