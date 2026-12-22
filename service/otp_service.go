package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	c "ofc-user-service/context"
	"ofc-user-service/logger"
	"ofc-user-service/models"
)

// OTP purposes. A purpose keeps codes for different flows (registration,
// login, password reset, ...) apart for the same phone number.
const (
	OTPPurposeRegistration = "REGISTRATION"
	OTPPurposePasswordLink = "PASSWORD_LINK"
)

// OTPPolicy bounds how codes are issued.
type OTPPolicy struct {
	Length             int
	TTL                time.Duration
	ResendCooldown     time.Duration
	MaxRequestsPerHour int
	MaxVerifyAttempts  int
	// VerifiedTokenTTL is how long the token Verify returns stays valid.
	VerifiedTokenTTL time.Duration
}

type VerifiedOTP struct {
	Token     string
	ExpiresAt time.Time
}

// IssuedOTP is a freshly issued code. Code is the plain value and must
// only ever be delivered to the recipient (or returned in development).
type IssuedOTP struct {
	Code        string
	ExpiresAt   time.Time
	ResendAfter time.Duration
}

// OTPService issues one-time passcodes and keeps them in Redis. A code is
// held against the device it was requested from (devices.id), while the
// resend cooldown and hourly cap apply per recipient, so switching devices
// can't be used to flood a phone. Only an HMAC of the code is stored.
// Issuing is a single atomic Lua script, so the limits hold across
// concurrent requests and multiple service instances.
//
// Keys per (purpose, tenant, recipient [, device]), sharing one hash tag so
// they live on the same Redis Cluster slot:
//
//	otp:{P:T:R}:device:D:code  hash {code_hash, attempts, max_attempts, created_at}, TTL = policy.TTL
//	otp:{P:T:R}:cooldown       set while a resend is not yet allowed
//	otp:{P:T:R}:hourly         number of codes issued in the current hour window
//	otp:{P:T:R}:verified:H     hash {purpose, sp_id, recipient, device_id}, H = sha256(token), TTL = policy.VerifiedTokenTTL
type OTPService struct {
	redis  *redis.Client
	secret []byte
	policy OTPPolicy
	now    func() time.Time
}

func NewOTPService(client *redis.Client, hashSecret string, policy OTPPolicy) *OTPService {
	return &OTPService{redis: client, secret: []byte(hashSecret), policy: policy, now: time.Now}
}

// issueScript atomically: rejects while the cooldown key exists, rejects
// once the hourly counter reached the cap, otherwise replaces the code,
// starts the cooldown and bumps the counter. Returns {status, wait_ms}
// with status 0 = issued, 1 = cooldown, 2 = hourly cap.
var issueScript = redis.NewScript(`
local wait = redis.call('PTTL', KEYS[2])
if wait > 0 then
  return {1, wait}
end
local issued = tonumber(redis.call('GET', KEYS[3]) or '0')
if issued >= tonumber(ARGV[4]) then
  return {2, redis.call('PTTL', KEYS[3])}
end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'code_hash', ARGV[1], 'attempts', 0, 'max_attempts', ARGV[5], 'created_at', ARGV[6])
redis.call('PEXPIRE', KEYS[1], ARGV[2])
redis.call('SET', KEYS[2], 1, 'PX', ARGV[3])
if redis.call('INCR', KEYS[3]) == 1 then
  redis.call('PEXPIRE', KEYS[3], 3600000)
end
return {0, 0}
`)

// revokeScript undoes an issue whose delivery failed: the code is dropped
// and it no longer counts against the cooldown or the hourly cap.
var revokeScript = redis.NewScript(`
redis.call('DEL', KEYS[1], KEYS[2])
if tonumber(redis.call('GET', KEYS[3]) or '0') > 0 then
  redis.call('DECR', KEYS[3])
end
return 1
`)

// Issue generates a code for recipient, stores its hash against deviceID
// and enforces the resend cooldown and hourly cap (returned as
// RATE_LIMITED AppErrors).
func (s *OTPService) Issue(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID) (*IssuedOTP, error) {
	code, err := generateNumericCode(s.policy.Length)
	if err != nil {
		return nil, fmt.Errorf("otp: generating code: %w", err)
	}

	now := s.now().UTC()
	res, err := issueScript.Run(stdContext(ctx), s.redis, s.keys(purpose, spID, recipient, deviceID),
		s.hash(purpose, spID, recipient, deviceID, code),
		s.policy.TTL.Milliseconds(),
		s.policy.ResendCooldown.Milliseconds(),
		s.policy.MaxRequestsPerHour,
		s.policy.MaxVerifyAttempts,
		now.Unix(),
	).Int64Slice()
	if err != nil {
		return nil, fmt.Errorf("otp: storing code: %w", err)
	}

	switch status, wait := res[0], time.Duration(res[1])*time.Millisecond; status {
	case 0:
		return &IssuedOTP{Code: code, ExpiresAt: now.Add(s.policy.TTL), ResendAfter: s.policy.ResendCooldown}, nil
	case 1:
		return nil, models.NewAppError(models.CodeOTPResendCooldown).WithRetryAfter(roundUpToSecond(wait))
	case 2:
		return nil, models.NewAppError(models.CodeOTPHourlyLimit).WithRetryAfter(roundUpToSecond(wait))
	default:
		return nil, fmt.Errorf("otp: unexpected issue status %d", status)
	}
}

// reserveScript is issueScript without storing a code: it atomically
// checks the cooldown and hourly cap and, if allowed, starts the cooldown
// and counts the code. Returns {status, wait_ms} like issueScript.
var reserveScript = redis.NewScript(`
local wait = redis.call('PTTL', KEYS[1])
if wait > 0 then
  return {1, wait}
end
local issued = tonumber(redis.call('GET', KEYS[2]) or '0')
if issued >= tonumber(ARGV[2]) then
  return {2, redis.call('PTTL', KEYS[2])}
end
redis.call('SET', KEYS[1], 1, 'PX', ARGV[1])
if redis.call('INCR', KEYS[2]) == 1 then
  redis.call('PEXPIRE', KEYS[2], 3600000)
end
return {0, 0}
`)

// storeScript replaces the code held against one device.
var storeScript = redis.NewScript(`
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'code_hash', ARGV[1], 'attempts', 0, 'max_attempts', ARGV[3], 'created_at', ARGV[4])
redis.call('PEXPIRE', KEYS[1], ARGV[2])
return 1
`)

// Reserve claims the right to send recipient a code now: atomically, it
// rejects while the resend cooldown runs or the hourly cap is reached
// (RATE_LIMITED AppErrors) and otherwise starts the cooldown and counts the
// code. Of many concurrent requests for one recipient exactly one wins, so
// callers reserve BEFORE doing any database work, then IssueReserved once
// they know the device. A reservation that ends up unused must be released
// with Revoke / RevokeQuietly.
func (s *OTPService) Reserve(ctx c.Context, purpose string, spID uuid.UUID, recipient string) error {
	keys := s.keys(purpose, spID, recipient, uuid.Nil)
	res, err := reserveScript.Run(stdContext(ctx), s.redis, keys[1:],
		s.policy.ResendCooldown.Milliseconds(),
		s.policy.MaxRequestsPerHour,
	).Int64Slice()
	if err != nil {
		return fmt.Errorf("otp: reserving: %w", err)
	}
	switch status, wait := res[0], time.Duration(res[1])*time.Millisecond; status {
	case 0:
		return nil
	case 1:
		return models.NewAppError(models.CodeOTPResendCooldown).WithRetryAfter(roundUpToSecond(wait))
	case 2:
		return models.NewAppError(models.CodeOTPHourlyLimit).WithRetryAfter(roundUpToSecond(wait))
	default:
		return fmt.Errorf("otp: unexpected reserve status %d", status)
	}
}

// IssueReserved generates a code for a recipient previously Reserved and
// stores its hash against deviceID. It does not check the limits again:
// the reservation already counted this code.
func (s *OTPService) IssueReserved(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID) (*IssuedOTP, error) {
	code, err := generateNumericCode(s.policy.Length)
	if err != nil {
		return nil, fmt.Errorf("otp: generating code: %w", err)
	}
	now := s.now().UTC()
	keys := s.keys(purpose, spID, recipient, deviceID)
	if err := storeScript.Run(stdContext(ctx), s.redis, keys[:1],
		s.hash(purpose, spID, recipient, deviceID, code),
		s.policy.TTL.Milliseconds(),
		s.policy.MaxVerifyAttempts,
		now.Unix(),
	).Err(); err != nil {
		return nil, fmt.Errorf("otp: storing code: %w", err)
	}
	return &IssuedOTP{Code: code, ExpiresAt: now.Add(s.policy.TTL), ResendAfter: s.policy.ResendCooldown}, nil
}

// Revoke drops the code held against deviceID and releases the
// recipient's cooldown and hourly-cap slot. Used when the code could not be
// delivered.
func (s *OTPService) Revoke(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID) error {
	if err := revokeScript.Run(stdContext(ctx), s.redis, s.keys(purpose, spID, recipient, deviceID)).Err(); err != nil {
		return fmt.Errorf("otp: revoking code: %w", err)
	}
	return nil
}

// RevokeQuietly is Revoke for failure paths: the request has already
// failed and the caller returns that error, so a revoke error is only
// logged (the code then simply expires).
func (s *OTPService) RevokeQuietly(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID) {
	if err := s.Revoke(ctx, purpose, spID, recipient, deviceID); err != nil {
		logger.LogError(ctx.Session(), err)
	}
}

// verifyScript checks a code and, on a match, consumes it AND stores the
// verified-token record in the same atomic step, so a code can never be
// used up without its token existing (and no concurrent caller can match
// the same code twice).
//
// KEYS[1] = code key, KEYS[2] = verified-token key (same {hash tag}, so
// this also works on Redis Cluster).
// ARGV[1] = HMAC of the submitted code, ARGV[2] = token TTL (ms),
// ARGV[3..6] = purpose, sp_id, recipient, device_id stored on the token.
//
// Returns 0 = verified, 1 = no code (expired/used/never issued),
// 2 = wrong code (attempts left), 3 = attempts exhausted (code destroyed).
var verifyScript = redis.NewScript(`
local h = redis.call('HMGET', KEYS[1], 'code_hash', 'attempts', 'max_attempts')
if not h[1] then
  return 1
end
local max = tonumber(h[3])
if tonumber(h[2]) >= max then
  redis.call('DEL', KEYS[1])
  return 3
end
if h[1] ~= ARGV[1] then
  if redis.call('HINCRBY', KEYS[1], 'attempts', 1) >= max then
    redis.call('DEL', KEYS[1])
    return 3
  end
  return 2
end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[2], 'purpose', ARGV[3], 'sp_id', ARGV[4], 'recipient', ARGV[5], 'device_id', ARGV[6])
redis.call('PEXPIRE', KEYS[2], ARGV[2])
return 0
`)

// Verify checks code against the one held for (purpose, tenant, recipient,
// device). On a match the code is consumed and a single-use token is
// returned; the token is stored only as a SHA-256 hash, under the
// recipient's hash tag (see verifiedTokenKey), valid for
// policy.VerifiedTokenTTL. Wrong/expired codes return CodeInvalidOTP; the
// last allowed wrong attempt destroys the code and returns
// CodeTooManyFailedOTPAttempts.
func (s *OTPService) Verify(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID, code string) (*VerifiedOTP, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("otp: generating token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	// Taken before the script runs, so the reported expiry is never later
	// than the real one.
	now := s.now().UTC()

	status, err := verifyScript.Run(stdContext(ctx), s.redis,
		[]string{s.keys(purpose, spID, recipient, deviceID)[0], s.verifiedTokenKey(purpose, spID, recipient, token)},
		s.hash(purpose, spID, recipient, deviceID, code),
		s.policy.VerifiedTokenTTL.Milliseconds(),
		purpose, spID.String(), recipient, deviceID.String(),
	).Int()
	if err != nil {
		return nil, fmt.Errorf("otp: verifying code: %w", err)
	}

	switch status {
	case 0:
		return &VerifiedOTP{Token: token, ExpiresAt: now.Add(s.policy.VerifiedTokenTTL)}, nil
	case 1, 2:
		return nil, models.NewAppError(models.CodeInvalidOTP)
	case 3:
		return nil, models.NewAppError(models.CodeTooManyFailedOTPAttempts)
	default:
		return nil, fmt.Errorf("otp: unexpected verify status %d", status)
	}
}

func (s *OTPService) RevokeVerifiedQuietly(ctx c.Context, purpose string, spID uuid.UUID, recipient, token string) {
	if err := s.redis.Del(stdContext(ctx), s.verifiedTokenKey(purpose, spID, recipient, token)).Err(); err != nil {
		logger.LogError(ctx.Session(), fmt.Errorf("otp: revoking verified token: %w", err))
	}
}

type VerifiedRecord struct {
	Purpose   string
	SPID      uuid.UUID
	Recipient string
	DeviceID  uuid.UUID
}

func (s *OTPService) GetVerified(ctx c.Context, purpose string, spID uuid.UUID, recipient, token string) (*VerifiedRecord, error) {
	fields, err := s.redis.HGetAll(stdContext(ctx), s.verifiedTokenKey(purpose, spID, recipient, token)).Result()
	if err != nil {
		return nil, fmt.Errorf("otp: reading verified token: %w", err)
	}
	if len(fields) == 0 {
		return nil, nil
	}
	rec := &VerifiedRecord{Purpose: fields["purpose"], Recipient: fields["recipient"]}
	if rec.SPID, err = uuid.Parse(fields["sp_id"]); err != nil {
		return nil, fmt.Errorf("otp: verified token has a bad sp_id: %w", err)
	}
	if rec.DeviceID, err = uuid.Parse(fields["device_id"]); err != nil {
		return nil, fmt.Errorf("otp: verified token has a bad device_id: %w", err)
	}
	return rec, nil
}

func (s *OTPService) ConsumeVerified(ctx c.Context, purpose string, spID uuid.UUID, recipient, token string) (bool, error) {
	n, err := s.redis.Del(stdContext(ctx), s.verifiedTokenKey(purpose, spID, recipient, token)).Result()
	if err != nil {
		return false, fmt.Errorf("otp: consuming verified token: %w", err)
	}
	return n == 1, nil
}

func (s *OTPService) verifiedTokenKey(purpose string, spID uuid.UUID, recipient, token string) string {
	sum := sha256.Sum256([]byte(token))
	return otpTag(purpose, spID, recipient) + ":verified:" + hex.EncodeToString(sum[:])
}

func otpTag(purpose string, spID uuid.UUID, recipient string) string {
	return "otp:{" + purpose + ":" + spID.String() + ":" + recipient + "}"
}

func (s *OTPService) keys(purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID) []string {
	tag := otpTag(purpose, spID, recipient)
	return []string{tag + ":device:" + deviceID.String() + ":code", tag + ":cooldown", tag + ":hourly"}
}

// hash is an HMAC-SHA256 under a server-side secret, bound to the purpose,
// tenant, recipient and device: a plain hash of a 6-digit code would be
// brute forced instantly from a Redis dump, and binding stops cross-use.
func (s *OTPService) hash(purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID, code string) string {
	mac := hmac.New(sha256.New, s.secret)
	for _, part := range []string{purpose, spID.String(), recipient, deviceID.String(), code} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// generateNumericCode draws each digit uniformly from crypto/rand.
func generateNumericCode(length int) (string, error) {
	if length < 4 || length > 10 {
		return "", errors.New("otp length must be between 4 and 10")
	}
	var b strings.Builder
	b.Grow(length)
	ten := big.NewInt(10)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, ten)
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('0' + n.Int64()))
	}
	return b.String(), nil
}

// stdContext returns ctx's standard context (for cancellation/deadlines),
// falling back to Background for a bare c.Context.
func stdContext(ctx c.Context) context.Context {
	if base := ctx.Context(); base != nil {
		return base
	}
	return context.Background()
}

func roundUpToSecond(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	return (d + time.Second - 1).Truncate(time.Second)
}
