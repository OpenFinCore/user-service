package service

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"ofc-user-service/models"
)

// LoginAttemptService against miniredis (it runs the Lua scripts): counts,
// TTLs, lock, release, reset, the concurrent burst limit and Redis down.

const attemptPhone = "+923001234567"

func newTestAttempts(t *testing.T, max int, lockout time.Duration) (*LoginAttemptService, *miniredis.Miniredis, uuid.UUID) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return NewLoginAttemptService(client, max, lockout), mr, uuid.New()
}

func attemptKeys(tenant uuid.UUID) (fails, lock string) {
	tag := "login:{" + tenant.String() + ":" + attemptPhone + "}:"
	return tag + "fails", tag + "lock"
}

func TestLoginAttempts_CountsWithTTL(t *testing.T) {
	s, mr, tenant := newTestAttempts(t, 5, 15*time.Minute)
	fails, lock := attemptKeys(tenant)
	for want := 1; want <= 5; want++ {
		got, err := s.Reserve(bg(), tenant, attemptPhone)
		if err != nil || got != want {
			t.Fatalf("attempt %d: got %d %v", want, got, err)
		}
	}
	if v, _ := mr.Get(fails); v != "5" {
		t.Fatalf("fails = %q", v)
	}
	if ttl := mr.TTL(fails); ttl != 15*time.Minute {
		t.Fatalf("fails TTL = %v (set once, from the first attempt)", ttl)
	}
	if mr.Exists(lock) {
		t.Fatal("not locked until the limit is passed")
	}
}

func TestLoginAttempts_KeysAreTenantAndPhoneScoped(t *testing.T) {
	s, _, tenant := newTestAttempts(t, 2, time.Minute)
	for range 2 {
		if _, err := s.Reserve(bg(), tenant, attemptPhone); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.Reserve(bg(), uuid.New(), attemptPhone); err != nil || n != 1 {
		t.Fatalf("another tenant has its own count: %d %v", n, err)
	}
	if n, err := s.Reserve(bg(), tenant, "+923009999999"); err != nil || n != 1 {
		t.Fatalf("another phone has its own count: %d %v", n, err)
	}
}

func TestLoginAttempts_LockIfExhausted(t *testing.T) {
	s, mr, tenant := newTestAttempts(t, 3, 10*time.Minute)
	fails, lock := attemptKeys(tenant)

	if err := s.LockIfExhausted(bg(), tenant, attemptPhone, 2); err != nil {
		t.Fatalf("attempt 2 of 3 must not lock: %v", err)
	}
	if mr.Exists(lock) {
		t.Fatal("no lock key expected")
	}

	for range 3 {
		if _, err := s.Reserve(bg(), tenant, attemptPhone); err != nil {
			t.Fatal(err)
		}
	}
	err := s.LockIfExhausted(bg(), tenant, attemptPhone, 3)
	wantAppError(t, err, models.CodeAccountLocked)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != 10*time.Minute {
		t.Fatalf("Retry-After = %v", appErr.RetryAfter)
	}
	if !mr.Exists(lock) || mr.TTL(lock) != 10*time.Minute {
		t.Fatalf("lock key missing or wrong TTL (%v)", mr.TTL(lock))
	}
	if mr.Exists(fails) {
		t.Fatal("locking clears the count")
	}

	// While locked: every reserve answers 2014 with the remaining time.
	mr.FastForward(4 * time.Minute)
	_, err = s.Reserve(bg(), tenant, attemptPhone)
	wantAppError(t, err, models.CodeAccountLocked)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != 6*time.Minute {
		t.Fatalf("want remaining 6m, got %v", appErr.RetryAfter)
	}
	if mr.Exists(fails) {
		t.Fatal("a locked phone must not count attempts")
	}

	// After the lock expires: a fresh window.
	mr.FastForward(6 * time.Minute)
	if n, err := s.Reserve(bg(), tenant, attemptPhone); err != nil || n != 1 {
		t.Fatalf("after the lock: got %d %v", n, err)
	}
}

func TestLoginAttempts_BurstPastLimitLocks(t *testing.T) {
	s, mr, tenant := newTestAttempts(t, 2, time.Minute)
	_, lock := attemptKeys(tenant)
	for range 2 {
		if _, err := s.Reserve(bg(), tenant, attemptPhone); err != nil {
			t.Fatal(err)
		}
	}
	// A third request that arrives before the second one was answered.
	_, err := s.Reserve(bg(), tenant, attemptPhone)
	wantAppError(t, err, models.CodeAccountLocked)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != time.Minute {
		t.Fatalf("Retry-After = %v", appErr.RetryAfter)
	}
	if !mr.Exists(lock) {
		t.Fatal("a burst past the limit must lock")
	}
}

func TestLoginAttempts_WindowExpires(t *testing.T) {
	s, mr, tenant := newTestAttempts(t, 3, time.Minute)
	for range 2 {
		if _, err := s.Reserve(bg(), tenant, attemptPhone); err != nil {
			t.Fatal(err)
		}
	}
	mr.FastForward(time.Minute)
	if n, err := s.Reserve(bg(), tenant, attemptPhone); err != nil || n != 1 {
		t.Fatalf("the count expires with its window, got %d %v", n, err)
	}
}

func TestLoginAttempts_Release(t *testing.T) {
	s, mr, tenant := newTestAttempts(t, 5, time.Minute)
	fails, _ := attemptKeys(tenant)

	for range 2 {
		if _, err := s.Reserve(bg(), tenant, attemptPhone); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Release(bg(), tenant, attemptPhone); err != nil {
		t.Fatal(err)
	}
	if v, _ := mr.Get(fails); v != "1" {
		t.Fatalf("want 1 after release, got %q", v)
	}
	if mr.TTL(fails) <= 0 {
		t.Fatal("release must keep the TTL")
	}
	if err := s.Release(bg(), tenant, attemptPhone); err != nil {
		t.Fatal(err)
	}
	if mr.Exists(fails) {
		t.Fatal("releasing the last attempt deletes the key")
	}
	// Releasing with nothing reserved is harmless (never negative).
	if err := s.Release(bg(), tenant, attemptPhone); err != nil {
		t.Fatal(err)
	}
	if mr.Exists(fails) {
		t.Fatal("no key may be created by release")
	}
}

func TestLoginAttempts_ResetKeepsLock(t *testing.T) {
	s, mr, tenant := newTestAttempts(t, 5, time.Minute)
	fails, lock := attemptKeys(tenant)
	if _, err := s.Reserve(bg(), tenant, attemptPhone); err != nil {
		t.Fatal(err)
	}
	if err := s.Reset(bg(), tenant, attemptPhone); err != nil {
		t.Fatal(err)
	}
	if mr.Exists(fails) {
		t.Fatal("reset clears the count")
	}
	if err := mr.Set(lock, "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Reset(bg(), tenant, attemptPhone); err != nil {
		t.Fatal(err)
	}
	if !mr.Exists(lock) {
		t.Fatal("reset must not lift a lock")
	}
}

// Concurrency: N goroutines on one phone get at most max password checks
// between them; everyone else is locked out.
func TestLoginAttempts_ConcurrentBurstGetsExactlyMax(t *testing.T) {
	const max, n = 5, 50
	s, mr, tenant := newTestAttempts(t, max, time.Minute)
	_, lock := attemptKeys(tenant)

	var allowed, locked, other atomic.Int32
	seen := make([]atomic.Bool, max+1)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			attempt, err := s.Reserve(bg(), tenant, attemptPhone)
			switch {
			case err == nil:
				allowed.Add(1)
				if attempt < 1 || attempt > max || seen[attempt].Swap(true) {
					other.Add(1) // out of range or handed out twice
				}
			case isCode(err, models.CodeAccountLocked):
				locked.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if allowed.Load() != max || locked.Load() != n-max || other.Load() != 0 {
		t.Fatalf("allowed=%d locked=%d other=%d, want %d/%d/0", allowed.Load(), locked.Load(), other.Load(), max, n-max)
	}
	if !mr.Exists(lock) {
		t.Fatal("the burst must leave the phone locked")
	}
}

func TestLoginAttempts_RedisDownFailsClosed(t *testing.T) {
	s, mr, tenant := newTestAttempts(t, 5, time.Minute)
	mr.Close()

	_, err := s.Reserve(bg(), tenant, attemptPhone)
	wantAppError(t, err, models.CodeServiceUnavailable)

	err = s.LockIfExhausted(bg(), tenant, attemptPhone, 5)
	wantAppError(t, err, models.CodeServiceUnavailable)

	if err := s.Release(bg(), tenant, attemptPhone); err == nil || isAppError(err) {
		t.Fatalf("release: want a wrapped internal error, got %v", err)
	}
	if err := s.Reset(bg(), tenant, attemptPhone); err == nil || isAppError(err) {
		t.Fatalf("reset: want a wrapped internal error, got %v", err)
	}
}

func isCode(err error, rc models.ResponseCode) bool {
	appErr, ok := models.AsAppError(err)
	return ok && appErr.Code == rc.Code
}
