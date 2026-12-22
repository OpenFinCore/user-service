package service

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"ofc-user-service/models"
)

// The constructors wire every dependency (a nil one would panic on first
// use in production, not in the fakes-based tests).
func TestConstructors_WireAllDependencies(t *testing.T) {
	store := &fakeStore{}
	reg := NewRegistrationService(store, &ServiceProviderService{}, &UserService{}, &DeviceService{}, &RoleService{},
		&UserTypeService{}, &CountryService{}, &UserStatusService{}, &TwoFactorStatusService{}, &PasswordResetTokenService{},
		PasswordSetupPolicy{TokenTTL: time.Hour, LinkURL: "https://x.co"}, &OTPService{}, &AuditLogService{}, &fakeSMS{}, prodConfig())
	if reg.store == nil || reg.serviceProviders == nil || reg.users == nil || reg.devices == nil || reg.roles == nil ||
		reg.userTypes == nil || reg.countries == nil || reg.userStatuses == nil || reg.twoFactorStatuses == nil ||
		reg.passwordTokens == nil || reg.otps == nil || reg.audit == nil || reg.sms == nil || reg.config == nil ||
		reg.passwordSetup.TokenTTL != time.Hour {
		t.Fatalf("registration service not fully wired: %+v", reg)
	}

	pw := NewPasswordService(store, &ServiceProviderService{}, &UserService{}, &UserStatusService{}, &PasswordResetTokenService{},
		&OTPService{}, &AuditLogService{}, &fakeSMS{}, prodConfig())
	if pw.store == nil || pw.serviceProviders == nil || pw.users == nil || pw.userStatuses == nil || pw.tokens == nil ||
		pw.limits == nil || pw.audit == nil || pw.sms == nil || pw.config == nil {
		t.Fatalf("password service not fully wired: %+v", pw)
	}
}

// Redis down: every OTP operation fails closed with an internal error.
func TestOTPService_RedisDownFailsClosed(t *testing.T) {
	s, mr := newTestOTPService(t)
	mr.Close()
	sp := uuid.New()

	if _, err := s.Issue(bg(), OTPPurposeRegistration, sp, verifyPhone, dev); err == nil {
		t.Fatal("Issue")
	}
	if err := s.Reserve(bg(), OTPPurposeRegistration, sp, verifyPhone); err == nil || isAppError(err) {
		t.Fatalf("Reserve: want internal error, got %v", err)
	}
	if _, err := s.IssueReserved(bg(), OTPPurposeRegistration, sp, verifyPhone, dev); err == nil {
		t.Fatal("IssueReserved")
	}
	if err := s.Revoke(bg(), OTPPurposeRegistration, sp, verifyPhone, dev); err == nil {
		t.Fatal("Revoke")
	}
	s.RevokeQuietly(bg(), OTPPurposeRegistration, sp, verifyPhone, dev) // logs, never panics
	if _, err := s.Verify(bg(), OTPPurposeRegistration, sp, verifyPhone, dev, "123456"); err == nil {
		t.Fatal("Verify")
	}
}

func TestRegisterPending_RequiresDeviceIdentity(t *testing.T) {
	s := NewDeviceService(&fakeStore{}, NewDeviceStatusService(&fakeStore{}))
	if _, err := s.RegisterPending(bg(), uuid.New(), models.Device{DeviceType: "WEB"}); err != models.ErrClientDeviceIDRequired {
		t.Fatalf("want ErrClientDeviceIDRequired, got %v", err)
	}
	if _, err := s.RegisterPending(bg(), uuid.New(), models.Device{ClientDeviceID: "d"}); err != models.ErrDeviceTypeRequired {
		t.Fatalf("want ErrDeviceTypeRequired, got %v", err)
	}
}
