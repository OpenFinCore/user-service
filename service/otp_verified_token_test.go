package service

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

// GetVerified / ConsumeVerified: the registration token issued by Verify and
// used by Register.

func verifyForToken(t *testing.T, s *OTPService, sp uuid.UUID) string {
	t.Helper()
	code, _ := issueForVerify(t, s, sp)
	v, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, code)
	if err != nil {
		t.Fatal(err)
	}
	return v.Token
}

func TestOTPGetVerified_ReturnsRecordWithoutConsuming(t *testing.T) {
	s, _ := newTestOTPService(t)
	sp := uuid.New()
	token := verifyForToken(t, s, sp)

	for i := 0; i < 2; i++ { // reading twice: not consumed
		rec, err := s.GetVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, token)
		if err != nil {
			t.Fatal(err)
		}
		if rec == nil || rec.Purpose != OTPPurposeRegistration || rec.SPID != sp || rec.Recipient != verifyPhone || rec.DeviceID != dev {
			t.Fatalf("unexpected record %+v", rec)
		}
	}
}

func TestOTPGetVerified_UnknownTokenOrScope(t *testing.T) {
	s, _ := newTestOTPService(t)
	sp := uuid.New()
	token := verifyForToken(t, s, sp)

	cases := map[string]func() (*VerifiedRecord, error){
		"unknown token": func() (*VerifiedRecord, error) {
			return s.GetVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, "nope")
		},
		"other tenant": func() (*VerifiedRecord, error) {
			return s.GetVerified(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, token)
		},
		"other phone": func() (*VerifiedRecord, error) {
			return s.GetVerified(bg(), OTPPurposeRegistration, sp, "+923009999999", token)
		},
		"other purpose": func() (*VerifiedRecord, error) {
			return s.GetVerified(bg(), OTPPurposePasswordLink, sp, verifyPhone, token)
		},
	}
	for name, get := range cases {
		t.Run(name, func(t *testing.T) {
			rec, err := get()
			if err != nil || rec != nil {
				t.Fatalf("want nil, nil; got %+v, %v", rec, err)
			}
		})
	}
}

func TestOTPGetVerified_ExpiresWithTTL(t *testing.T) {
	s, mr := newTestOTPService(t)
	sp := uuid.New()
	token := verifyForToken(t, s, sp)

	mr.FastForward(s.policy.VerifiedTokenTTL)
	if rec, err := s.GetVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, token); err != nil || rec != nil {
		t.Fatalf("expired token must be gone, got %+v, %v", rec, err)
	}
}

func TestOTPGetVerified_CorruptRecord(t *testing.T) {
	for field, value := range map[string]string{"sp_id": "not-a-uuid", "device_id": "not-a-uuid"} {
		t.Run(field, func(t *testing.T) {
			s, mr := newTestOTPService(t)
			sp := uuid.New()
			token := verifyForToken(t, s, sp)
			mr.HSet(s.verifiedTokenKey(OTPPurposeRegistration, sp, verifyPhone, token), field, value)

			if _, err := s.GetVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, token); err == nil {
				t.Fatalf("a corrupt %s must be an error", field)
			}
		})
	}
}

func TestOTPConsumeVerified_SingleUse(t *testing.T) {
	s, _ := newTestOTPService(t)
	sp := uuid.New()
	token := verifyForToken(t, s, sp)

	ok, err := s.ConsumeVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, token)
	if err != nil || !ok {
		t.Fatalf("first consume must win: %v %v", ok, err)
	}
	ok, err = s.ConsumeVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, token)
	if err != nil || ok {
		t.Fatalf("second consume must lose: %v %v", ok, err)
	}
	if rec, _ := s.GetVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, token); rec != nil {
		t.Fatal("a consumed token must be gone")
	}
}

func TestOTPConsumeVerified_ConcurrentOnlyOneWins(t *testing.T) {
	s, _ := newTestOTPService(t)
	sp := uuid.New()
	token := verifyForToken(t, s, sp)

	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ConsumeVerified(bg(), OTPPurposeRegistration, sp, verifyPhone, token); err == nil && ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("want exactly 1 winner, got %d", wins.Load())
	}
}

func TestOTPVerifiedToken_RedisDown(t *testing.T) {
	s, mr := newTestOTPService(t)
	mr.Close()

	if _, err := s.GetVerified(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, "t"); err == nil {
		t.Fatal("GetVerified must fail when Redis is down")
	}
	if _, err := s.ConsumeVerified(bg(), OTPPurposeRegistration, uuid.New(), verifyPhone, "t"); err == nil {
		t.Fatal("ConsumeVerified must fail when Redis is down")
	}
}
