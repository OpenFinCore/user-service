package service

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	c "ofc-user-service/context"
	"ofc-user-service/models"
)

// LoginAttemptService limits password guesses per tenant + phone number in
// Redis. It counts every phone the same way, registered or not, so the
// lockout itself can't be used to find out which numbers have an account.
//
// An attempt is reserved before the password is checked: concurrent
// requests can never get more than max checks per window between them.
//
// Keys (hash tag {tenant:phone}, same Redis Cluster slot):
//
//	login:{<tenant>:<phone>}:fails  attempts in the current window (TTL = lockout)
//	login:{<tenant>:<phone>}:lock   present while the phone is locked (TTL = lockout)
type LoginAttemptService struct {
	redis   *redis.Client
	max     int
	lockout time.Duration
}

func NewLoginAttemptService(rdb *redis.Client, maxAttempts int, lockout time.Duration) *LoginAttemptService {
	return &LoginAttemptService{redis: rdb, max: maxAttempts, lockout: lockout}
}

// reserveLoginAttemptScript: if locked, return {0, lock_ttl_ms}. Otherwise
// count the attempt; past the limit (a concurrent burst) lock instead and
// return {0, lockout_ms}; else return {1, attempt}.
var reserveLoginAttemptScript = redis.NewScript(`
local ttl = redis.call('PTTL', KEYS[2])
if ttl > 0 then return {0, ttl} end
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
if n > tonumber(ARGV[1]) then
  redis.call('SET', KEYS[2], '1', 'PX', ARGV[2])
  redis.call('DEL', KEYS[1])
  return {0, tonumber(ARGV[2])}
end
return {1, n}
`)

// lockLoginScript locks the phone and clears its attempt count.
var lockLoginScript = redis.NewScript(`
redis.call('SET', KEYS[2], '1', 'PX', ARGV[1])
redis.call('DEL', KEYS[1])
return 1
`)

// releaseLoginAttemptScript gives back one attempt (the request failed for
// an internal reason, not a wrong password).
var releaseLoginAttemptScript = redis.NewScript(`
local n = tonumber(redis.call('GET', KEYS[1]) or '0')
if n <= 1 then redis.call('DEL', KEYS[1]) else redis.call('DECR', KEYS[1]) end
return 1
`)

func (s *LoginAttemptService) keys(spID uuid.UUID, phone string) []string {
	tag := "login:{" + spID.String() + ":" + phone + "}:"
	return []string{tag + "fails", tag + "lock"}
}

// Reserve counts one login attempt and returns its number (1..max). A
// locked phone answers CodeAccountLocked with Retry-After. Redis down fails
// closed (CodeServiceUnavailable).
func (s *LoginAttemptService) Reserve(ctx c.Context, spID uuid.UUID, phone string) (int, error) {
	res, err := reserveLoginAttemptScript.Run(stdContext(ctx), s.redis, s.keys(spID, phone), s.max, s.lockout.Milliseconds()).Int64Slice()
	if err != nil {
		return 0, models.NewAppError(models.CodeServiceUnavailable).WithCause(fmt.Errorf("login attempts: reserving: %w", err))
	}
	if res[0] == 0 {
		return 0, models.NewAppError(models.CodeAccountLocked).WithRetryAfter(roundUpToSecond(time.Duration(res[1]) * time.Millisecond))
	}
	return int(res[1]), nil
}

// LockIfExhausted locks the phone when attempt was the last one allowed and
// returns the lock error to answer with; otherwise nil.
func (s *LoginAttemptService) LockIfExhausted(ctx c.Context, spID uuid.UUID, phone string, attempt int) error {
	if attempt < s.max {
		return nil
	}
	if err := lockLoginScript.Run(stdContext(ctx), s.redis, s.keys(spID, phone), s.lockout.Milliseconds()).Err(); err != nil {
		return models.NewAppError(models.CodeServiceUnavailable).WithCause(fmt.Errorf("login attempts: locking: %w", err))
	}
	return models.NewAppError(models.CodeAccountLocked).WithRetryAfter(roundUpToSecond(s.lockout))
}

// Release gives back a reserved attempt after an internal failure, so an
// outage can't lock users out.
func (s *LoginAttemptService) Release(ctx c.Context, spID uuid.UUID, phone string) error {
	if err := releaseLoginAttemptScript.Run(stdContext(ctx), s.redis, s.keys(spID, phone)).Err(); err != nil {
		return fmt.Errorf("login attempts: releasing: %w", err)
	}
	return nil
}

// Reset clears the attempt count after a successful login.
func (s *LoginAttemptService) Reset(ctx c.Context, spID uuid.UUID, phone string) error {
	if err := s.redis.Del(stdContext(ctx), s.keys(spID, phone)[0]).Err(); err != nil {
		return fmt.Errorf("login attempts: resetting: %w", err)
	}
	return nil
}
