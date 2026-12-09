package service

import (
	"encoding/base64"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"ofc-user-service/models"
)

// Unit tests for OTPService.Verify / RevokeVerifiedQuietly against
// miniredis, which executes the real Lua script.

const verifyPhone = "+923001234567"

// issueForVerify issues a real code for (sp, verifyPhone, dev) and returns
// it with the code key.
func issueForVerify(t *testing.T, s *OTPService, sp uuid.UUID) (code, codeKey string) {
	t.Helper()
	otp, err := s.Issue(bg(), OTPPurposeRegistration, sp, verifyPhone, dev)
	if err != nil {
		t.Fatal(err)
	}
	return otp.Code, s.keys(OTPPurposeRegistration, sp, verifyPhone, dev)[0]
}

func otherCode(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

func verifiedKeys(mr *miniredis.Miniredis) []string {
	var out []string
	for _, k := range mr.Keys() {
		if strings.Contains(k, ":verified:") {
			out = append(out, k)
		}
	}
	return out
}

func TestOTPVerify_ConsumesCodeAndStoresToken(t *testing.T) {
	s, mr := newTestOTPService(t)
	fixed := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return fixed }
	sp := uuid.New()
	code, codeKey := issueForVerify(t, s, sp)

	v, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
	if err != nil {
		t.Fatal(err)
	}

	if raw, err := base64.RawURLEncoding.DecodeString(v.Token); err != nil || len(raw) != 32 {
		t.Fatalf("token must be 32 random bytes, base64url: %q (%v)", v.Token, err)
	}
	if mr.Exists(codeKey) {
		t.Fatal("a verified code must be consumed")
	}
	key := s.verifiedTokenKey(OTPPurposeRegistration, sp, verifyPhone, v.Token)
	want := map[string]string{"purpose": OTPPurposeRegistration, "sp_id": sp.String(), "recipient": verifyPhone, "device_id": dev.String()}
	for f, w := range want {
		if got := mr.HGet(key, f); got != w {
			t.Fatalf("token field %s = %q, want %q", f, got, w)
		}
	}
	if ttl := mr.TTL(key); ttl != 15*time.Minute {
		t.Fatalf("token TTL = %v, want 15m", ttl)
	}
	if !v.ExpiresAt.Equal(fixed.Add(15 * time.Minute)) {
		t.Fatalf("ExpiresAt = %v, want %v", v.ExpiresAt, fixed.Add(15*time.Minute))
	}
	if keys := verifiedKeys(mr); len(keys) != 1 {
		t.Fatalf("want exactly one token record, got %v", keys)
	}
}

func TestOTPVerify_TokenStoredOnlyHashed(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, _ := issueForVerify(t, s, sp)

	v, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range mr.Keys() {
		if strings.Contains(k, v.Token) {
			t.Fatalf("raw token found in key %q", k)
		}
		if mr.Type(k) == "hash" {
			for _, f := range []string{"purpose", "sp_id", "recipient", "device_id", "code_hash"} {
				if strings.Contains(mr.HGet(k, f), v.Token) {
					t.Fatalf("raw token found in %s.%s", k, f)
				}
			}
		}
	}
}

func TestOTPVerify_TokensAreUnique(t *testing.T) {
	s, _ := newTestOTPService(t)
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		sp := uuid.New()
		code, _ := issueForVerify(t, s, sp)
		v, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
		if err != nil {
			t.Fatal(err)
		}
		if seen[v.Token] {
			t.Fatal("tokens must be unique")
		}
		seen[v.Token] = true
	}
}

func TestOTPVerify_WrongCodeCountsAttempt(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, codeKey := issueForVerify(t, s, sp)

	v, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, otherCode(code))

	wantAppError(t, err, models.CodeInvalidOTP)
	if v != nil {
		t.Fatal("a wrong code returns no token")
	}
	if !mr.Exists(codeKey) || mr.HGet(codeKey, "attempts") != "1" {
		t.Fatalf("code must survive with attempts=1, got exists=%v attempts=%q", mr.Exists(codeKey), mr.HGet(codeKey, "attempts"))
	}
	if keys := verifiedKeys(mr); len(keys) != 0 {
		t.Fatalf("a wrong code must store no token, got %v", keys)
	}
}

func TestOTPVerify_LockoutAfterMaxAttempts(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, codeKey := issueForVerify(t, s, sp)
	wrong := otherCode(code)

	for i := 1; i < s.policy.MaxVerifyAttempts; i++ {
		_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, wrong)
		wantAppError(t, err, models.CodeInvalidOTP)
	}
	_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, wrong)
	wantAppError(t, err, models.CodeTooManyFailedOTPAttempts)
	if mr.Exists(codeKey) {
		t.Fatal("the code must be destroyed at the last allowed attempt")
	}

	// The right code no longer works: the user must request a new one.
	_, err = s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
	wantAppError(t, err, models.CodeInvalidOTP)
	if keys := verifiedKeys(mr); len(keys) != 0 {
		t.Fatalf("no token after lockout, got %v", keys)
	}
}

func TestOTPVerify_AlreadyExhaustedCodeIsDestroyed(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, codeKey := issueForVerify(t, s, sp)
	mr.HSet(codeKey, "attempts", "5")

	_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)

	wantAppError(t, err, models.CodeTooManyFailedOTPAttempts)
	if mr.Exists(codeKey) {
		t.Fatal("an exhausted code must be deleted")
	}
}

func TestOTPVerify_NoCodeIssued(t *testing.T) {
	s, mr := newTestOTPService(t)

	_, err := s.Verify(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, dev, "123456")

	wantAppError(t, err, models.CodeInvalidOTP)
	if len(mr.Keys()) != 0 {
		t.Fatalf("verifying a missing code must not create keys, got %v", mr.Keys())
	}
}

func TestOTPVerify_SingleUse(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, _ := issueForVerify(t, s, sp)

	if _, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code); err != nil {
		t.Fatal(err)
	}
	_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)

	wantAppError(t, err, models.CodeInvalidOTP)
	if keys := verifiedKeys(mr); len(keys) != 1 {
		t.Fatalf("a replayed code must not mint a second token, got %v", keys)
	}
}

func TestOTPVerify_ExpiredCode(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, _ := issueForVerify(t, s, sp)
	mr.FastForward(s.policy.TTL + time.Second)

	_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)

	wantAppError(t, err, models.CodeInvalidOTP)
}

func TestOTPVerify_TokenExpires(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, _ := issueForVerify(t, s, sp)
	v, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
	if err != nil {
		t.Fatal(err)
	}
	key := s.verifiedTokenKey(OTPPurposeRegistration, sp, verifyPhone, v.Token)

	mr.FastForward(s.policy.VerifiedTokenTTL + time.Second)

	if mr.Exists(key) {
		t.Fatal("the token record must expire")
	}
}

// A code only verifies for the exact purpose, tenant, phone and device it
// was issued for, and a mismatch neither consumes it nor counts an attempt.
func TestOTPVerify_ScopedToPurposeTenantPhoneAndDevice(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, codeKey := issueForVerify(t, s, sp)

	cases := map[string]func() error{
		"other device": func() error {
			_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, uuid.New(), code)
			return err
		},
		"other phone": func() error {
			_, err := s.Verify(bg(), OTPPurposeRegistration, sp, "+923009999999", dev, code)
			return err
		},
		"other tenant": func() error {
			_, err := s.Verify(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, dev, code)
			return err
		},
		"other purpose": func() error {
			_, err := s.Verify(bg(), "LOGIN", sp, verifyPhone, dev, code)
			return err
		},
	}
	for name, verify := range cases {
		t.Run(name, func(t *testing.T) {
			wantAppError(t, verify(), models.CodeInvalidOTP)
			if mr.HGet(codeKey, "attempts") != "0" {
				t.Fatal("a mismatched scope must not count against the real code")
			}
		})
	}
	if _, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code); err != nil {
		t.Fatalf("the real code must still verify: %v", err)
	}
}

// The token record shares the code's hash tag, so the script stays atomic
// on Redis Cluster (both keys on one slot).
func TestOTPVerify_TokenKeySharesHashTag(t *testing.T) {
	s, _ := newTestOTPService(t)
	sp := uuid.New()
	tag := regexp.MustCompile(`\{[^}]*\}`)

	codeKey := s.keys(OTPPurposeRegistration, sp, verifyPhone, dev)[0]
	tokenKey := s.verifiedTokenKey(OTPPurposeRegistration, sp, verifyPhone, "tok")

	if tag.FindString(codeKey) != tag.FindString(tokenKey) {
		t.Fatalf("hash tags differ: %q vs %q", codeKey, tokenKey)
	}
	if !regexp.MustCompile(`^otp:\{REGISTRATION:[0-9a-f-]{36}:\+923001234567\}:verified:[0-9a-f]{64}$`).MatchString(tokenKey) {
		t.Fatalf("unexpected token key %q", tokenKey)
	}
	if s.verifiedTokenKey(OTPPurposeRegistration, sp, verifyPhone, "other") == tokenKey {
		t.Fatal("different tokens must map to different keys")
	}
}

func TestOTPVerify_ConcurrentCorrectCodesOnlyOneWins(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, _ := issueForVerify(t, s, sp)

	const n = 50
	var (
		wg                 sync.WaitGroup
		mu                 sync.Mutex
		ok, invalid, other int
		start              = make(chan struct{})
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
			mu.Lock()
			defer mu.Unlock()
			switch appErr, isApp := models.AsAppError(err); {
			case err == nil:
				ok++
			case isApp && appErr.Code == models.CodeInvalidOTP.Code:
				invalid++
			default:
				other++
			}
		}()
	}
	close(start)
	wg.Wait()

	if ok != 1 || invalid != n-1 || other != 0 {
		t.Fatalf("want 1 success and %d × 2007, got ok=%d invalid=%d other=%d", n-1, ok, invalid, other)
	}
	if keys := verifiedKeys(mr); len(keys) != 1 {
		t.Fatalf("want exactly one token record, got %d", len(keys))
	}
}

func TestOTPVerify_ConcurrentWrongCodesLockOutExactlyOnce(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, codeKey := issueForVerify(t, s, sp)
	wrong := otherCode(code)

	const n = 50
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		lockouts   int
		unexpected int
		start      = make(chan struct{})
	)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, wrong)
			mu.Lock()
			defer mu.Unlock()
			appErr, isApp := models.AsAppError(err)
			switch {
			case isApp && appErr.Code == models.CodeTooManyFailedOTPAttempts.Code:
				lockouts++
			case isApp && appErr.Code == models.CodeInvalidOTP.Code:
			default:
				unexpected++
			}
		}()
	}
	close(start)
	wg.Wait()

	if lockouts != 1 || unexpected != 0 {
		t.Fatalf("want exactly one lockout, got lockouts=%d unexpected=%d", lockouts, unexpected)
	}
	if mr.Exists(codeKey) {
		t.Fatal("the code must be destroyed")
	}
}

func TestOTPVerify_RedisUnavailable(t *testing.T) {
	s, mr := newTestOTPService(t)
	mr.Close()

	v, err := s.Verify(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, dev, "123456")

	if v != nil || err == nil {
		t.Fatalf("want an error, got %v, %v", v, err)
	}
	if _, isApp := models.AsAppError(err); isApp || !strings.Contains(err.Error(), "otp: verifying code") {
		t.Fatalf("want a wrapped internal error, got %v", err)
	}
}

func TestOTPVerify_UnexpectedScriptStatus(t *testing.T) {
	s, _ := newTestOTPService(t)
	orig := verifyScript
	verifyScript = redis.NewScript(`return 9`)
	t.Cleanup(func() { verifyScript = orig })

	v, err := s.Verify(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, dev, "123456")

	if v != nil || err == nil || !strings.Contains(err.Error(), "unexpected verify status 9") {
		t.Fatalf("want an unexpected-status error and no token, got %v, %v", v, err)
	}
}

func TestOTPRevokeVerifiedQuietly(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	code, _ := issueForVerify(t, s, sp)
	v, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
	if err != nil {
		t.Fatal(err)
	}

	s.RevokeVerifiedQuietly(bg(), OTPPurposeRegistration, sp, verifyPhone, v.Token)

	if keys := verifiedKeys(mr); len(keys) != 0 {
		t.Fatalf("token record must be deleted, got %v", keys)
	}
	// Revoking a token that doesn't exist is a no-op.
	s.RevokeVerifiedQuietly(bg(), OTPPurposeRegistration, sp, verifyPhone, "missing")
}

func TestOTPRevokeVerifiedQuietly_RedisUnavailableDoesNotPanic(t *testing.T) {
	s, mr := newTestOTPService(t)
	mr.Close()

	s.RevokeVerifiedQuietly(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, "tok")
}
