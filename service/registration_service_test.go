package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"ofc-user-service/conf"
	c "ofc-user-service/context"
	"ofc-user-service/models"
	utils "ofc-user-service/utils"
)

// ---- fakes ---------------------------------------------------------------

type fakeStore struct {
	commits, rollbacks int
	commitErr          error
}

func (s *fakeStore) DB() *gorm.DB                             { return nil }
func (s *fakeStore) BeginTx(ctx c.Context) (c.Context, error) { return ctx.WithTx(&gorm.DB{}), nil }
func (s *fakeStore) CommitTx(c.Context) error {
	if s.commitErr != nil {
		return s.commitErr
	}
	s.commits++
	return nil
}
func (s *fakeStore) Rollback(c.Context) error                                 { s.rollbacks++; return nil }
func (s *fakeStore) AdvisoryXactLock(c.Context, int64) error                  { return nil }
func (s *fakeStore) UpdateSeedRegistry(c.Context, *models.SeedRegistry) error { return nil }
func (s *fakeStore) GetSeedRegistryByFileName(c.Context, string) (*models.SeedRegistry, error) {
	return nil, nil
}
func (s *fakeStore) Ping(context.Context) error { return nil }
func (s *fakeStore) Close() error               { return nil }

// fakeTenants returns sp only when it is active, like GetActiveByID.
type fakeTenants struct{ sp *models.ServiceProvider }

func (f fakeTenants) GetActiveByID(c.Context, uuid.UUID) (*models.ServiceProvider, error) {
	if f.sp == nil || f.sp.StatusID != spActive {
		return nil, nil
	}
	return f.sp, nil
}

type fakeUsers struct {
	taken bool
	// createErr fails CreateUser; created (if set) records created users.
	createErr error
	created   *[]*models.User
}

func (f fakeUsers) PhoneExists(c.Context, uuid.UUID, string) (bool, error) { return f.taken, nil }

func (f fakeUsers) CreateUser(_ c.Context, u *models.User) error {
	if f.createErr != nil {
		return f.createErr
	}
	if u.ID == uuid.Nil {
		u.ID = uuid.New() // the database default
	}
	if f.created != nil {
		*f.created = append(*f.created, u)
	}
	return nil
}

type fakeDevices struct {
	registered []models.Device
	err        error
	// pending is what GetPending finds (matched on the client device id).
	pending  *models.Device
	getErr   error
	lookedUp []string

	activateErr  error
	notActivated bool
	activated    []uuid.UUID // device ids
}

func (f *fakeDevices) GetPending(_ c.Context, _ uuid.UUID, clientDeviceID string) (*models.Device, error) {
	f.lookedUp = append(f.lookedUp, clientDeviceID)
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.pending == nil || f.pending.ClientDeviceID != clientDeviceID {
		return nil, nil
	}
	return f.pending, nil
}

func (f *fakeDevices) ActivateForUser(_ c.Context, deviceID, _ uuid.UUID) (bool, error) {
	if f.activateErr != nil {
		return false, f.activateErr
	}
	if f.notActivated {
		return false, nil
	}
	f.activated = append(f.activated, deviceID)
	return true, nil
}

func (f *fakeDevices) RegisterPending(_ c.Context, spID uuid.UUID, info models.Device) (*models.Device, error) {
	if f.err != nil {
		return nil, f.err
	}
	info.ID, info.ServiceProviderID = uuid.New(), spID
	f.registered = append(f.registered, info)
	return &info, nil
}

type fakeOTPs struct {
	devices    []uuid.UUID
	issued     []string
	revoked    []string
	issueErr   error
	reserveErr error
	reserved   []string

	verifyRes     *VerifiedOTP
	verifyErr     error
	verifyCalls   []verifyCall
	revokedTokens []string

	verifiedRec    *VerifiedRecord
	getVerifiedErr error
	consumeErr     error
	notConsumed    bool
	consumed       int
}

type verifyCall struct {
	purpose, recipient, code string
	spID, deviceID           uuid.UUID
}

func (f *fakeOTPs) Verify(_ c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID, code string) (*VerifiedOTP, error) {
	f.verifyCalls = append(f.verifyCalls, verifyCall{purpose: purpose, recipient: recipient, code: code, spID: spID, deviceID: deviceID})
	return f.verifyRes, f.verifyErr
}

func (f *fakeOTPs) RevokeVerifiedQuietly(_ c.Context, _ string, _ uuid.UUID, _ string, token string) {
	f.revokedTokens = append(f.revokedTokens, token)
}

func (f *fakeOTPs) GetVerified(c.Context, string, uuid.UUID, string, string) (*VerifiedRecord, error) {
	return f.verifiedRec, f.getVerifiedErr
}

func (f *fakeOTPs) ConsumeVerified(c.Context, string, uuid.UUID, string, string) (bool, error) {
	if f.consumeErr != nil {
		return false, f.consumeErr
	}
	if f.notConsumed {
		return false, nil
	}
	f.consumed++
	return true, nil
}

func (f *fakeOTPs) Reserve(_ c.Context, _ string, _ uuid.UUID, recipient string) error {
	if f.reserveErr != nil {
		return f.reserveErr
	}
	f.reserved = append(f.reserved, recipient)
	return nil
}

func (f *fakeOTPs) IssueReserved(_ c.Context, _ string, _ uuid.UUID, recipient string, deviceID uuid.UUID) (*IssuedOTP, error) {
	if f.issueErr != nil {
		return nil, f.issueErr
	}
	f.issued = append(f.issued, recipient)
	f.devices = append(f.devices, deviceID)
	return &IssuedOTP{Code: "123456", ExpiresAt: time.Now().Add(5 * time.Minute), ResendAfter: time.Minute}, nil
}

func (f *fakeOTPs) RevokeQuietly(_ c.Context, _ string, _ uuid.UUID, recipient string, _ uuid.UUID) {
	f.revoked = append(f.revoked, recipient)
}

type fakeAudit struct {
	entries []AuditEvent
	err     error
}

func (f *fakeAudit) RecordEvent(_ c.Context, e AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.entries = append(f.entries, e)
	return nil
}

type fakeSMS struct {
	sent []string
	err  error
}

func (f *fakeSMS) Send(_ c.Context, to, _ string) error {
	f.sent = append(f.sent, to)
	return f.err
}

// ---- harness -------------------------------------------------------------

const (
	spActive    int16 = 1
	spSuspended int16 = 2
)

type registrationHarness struct {
	svc     *RegistrationService
	store   *fakeStore
	devices *fakeDevices
	otps    *fakeOTPs
	audit   *fakeAudit
	sms     *fakeSMS
	tenant  uuid.UUID
}

// devConfig and prodConfig are the stages the registration tests run in.
func devConfig() *conf.Config {
	return &conf.Config{Stage: conf.StageDevelopment, PasswordSetup: conf.PasswordSetupConfig{DevDefaultPassword: "Password@123"}}
}

func prodConfig() *conf.Config { return &conf.Config{Stage: conf.StageProduction} }

func newRegistrationHarness(config *conf.Config) *registrationHarness {
	h := &registrationHarness{store: &fakeStore{}, devices: &fakeDevices{}, otps: &fakeOTPs{}, audit: &fakeAudit{}, sms: &fakeSMS{}, tenant: uuid.New()}
	h.svc = &RegistrationService{
		store:            h.store,
		serviceProviders: fakeTenants{sp: &models.ServiceProvider{ID: h.tenant, StatusID: spActive}},
		users:            fakeUsers{},
		devices:          h.devices,
		otps:             h.otps,
		audit:            h.audit,
		sms:              h.sms,
		config:           config,
	}
	return h
}

func (h *registrationHarness) ctx() c.Context {
	return c.NewContext(context.Background()).WithServiceProviderID(h.tenant).WithDeviceMetaData(testDevice).WithSession("test")
}

func wantAppError(t *testing.T, err error, want models.ResponseCode) {
	t.Helper()
	appErr, ok := models.AsAppError(err)
	if !ok || appErr.Code != want.Code {
		t.Fatalf("want code %d (%s), got %v", want.Code, want.Message, err)
	}
}

var testDevice = models.DeviceHeaders{ClientDeviceID: "device-abc", DeviceType: "MOBILE_ANDROID", OSName: "Android"}

// ---- tests ---------------------------------------------------------------

func TestRequestOTP_DevelopmentReturnsCodeAndSkipsSMS(t *testing.T) {
	h := newRegistrationHarness(devConfig())

	res, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567", IPAddress: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Code == nil || *res.Code != "123456" {
		t.Fatalf("development must return the code, got %v", res.Code)
	}
	if len(h.sms.sent) != 0 {
		t.Fatal("development must not send SMS")
	}
	if len(h.otps.issued) != 1 || h.otps.issued[0] != "+923001234567" {
		t.Fatalf("want one OTP for the phone, got %v", h.otps.issued)
	}
	if len(h.audit.entries) != 1 || h.audit.entries[0].Action != "registration.otp_requested" {
		t.Fatalf("want one audit entry, got %+v", h.audit.entries)
	}
	if p := fmt.Sprint(h.audit.entries[0].Payload); strings.Contains(p, "3001234567") {
		t.Fatalf("audit payload must mask the phone: %s", p)
	}
}

func TestRequestOTP_ProductionSendsSMSAndHidesCode(t *testing.T) {
	h := newRegistrationHarness(prodConfig())
	res, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Code != nil {
		t.Fatal("code must never be returned outside development")
	}
	if len(h.sms.sent) != 1 || h.sms.sent[0] != "+923001234567" {
		t.Fatalf("want one SMS, got %v", h.sms.sent)
	}
}

func TestRequestOTP_SMSFailureRevokesAndReturnsUnavailable(t *testing.T) {
	h := newRegistrationHarness(prodConfig())
	h.sms.err = errors.New("provider down")
	_, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	wantAppError(t, err, models.CodeOTPDeliveryFailed)
	if len(h.otps.revoked) != 1 {
		t.Fatal("undelivered code must be revoked")
	}
}

func TestRequestOTP_AuditFailureRevokes(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	h.audit.err = errors.New("db down")
	_, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	if err == nil || len(h.otps.revoked) != 1 {
		t.Fatalf("want error and revoke, got err=%v revoked=%v", err, h.otps.revoked)
	}
	if _, ok := models.AsAppError(err); ok {
		t.Fatal("infrastructure errors must not be exposed as models.AppError")
	}
}

func TestRequestOTP_MissingTenant(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	_, err := h.svc.RequestOTP(c.NewContext(context.Background()), RequestOTPInput{PhoneNumber: "+923001234567"})
	wantAppError(t, err, models.CodeServiceProviderHeaderRequired)
}

func TestRequestOTP_UnknownOrInactiveTenant(t *testing.T) {
	for name, sp := range map[string]*models.ServiceProvider{"unknown": nil, "suspended": {StatusID: spSuspended}} {
		t.Run(name, func(t *testing.T) {
			h := newRegistrationHarness(devConfig())
			h.svc.serviceProviders = fakeTenants{sp: sp}
			_, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
			wantAppError(t, err, models.CodeServiceProviderNotFound)
			if len(h.otps.issued) != 0 {
				t.Fatal("no OTP may be issued for an inactive tenant")
			}
		})
	}
}

func TestRequestOTP_PhoneAlreadyRegistered(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	h.svc.users = fakeUsers{taken: true}
	_, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	wantAppError(t, err, models.CodePhoneAlreadyRegistered)
	if len(h.otps.issued) != 0 {
		t.Fatal("no OTP may be issued for a registered phone")
	}
}

func TestRequestOTP_RateLimitPassesThrough(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	h.otps.reserveErr = models.NewAppError(models.CodeOTPResendCooldown).WithRetryAfter(40 * time.Second)
	_, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	wantAppError(t, err, models.CodeOTPResendCooldown)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != 40*time.Second {
		t.Fatal("retry-after must be preserved")
	}
	if len(h.audit.entries) != 0 {
		t.Fatal("rate-limited requests must not be audited as issued")
	}
}

func TestRequestOTP_RegistersPendingDeviceAndHoldsOTPAgainstIt(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	res, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567", IPAddress: "10.0.0.1", UserAgent: "app/1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if len(h.devices.registered) != 1 {
		t.Fatalf("want one device registered, got %d", len(h.devices.registered))
	}
	d := h.devices.registered[0]
	if d.ClientDeviceID != "device-abc" || d.DeviceType != "MOBILE_ANDROID" || d.OSName == nil || *d.OSName != "Android" ||
		d.DeviceName != nil || d.IPAddress == nil || d.UserAgent == nil || *d.UserAgent != "app/1.0" || d.ServiceProviderID != h.tenant {
		t.Fatalf("unexpected device %+v", d)
	}
	if res.DeviceRecordID != d.ID || len(h.otps.devices) != 1 || h.otps.devices[0] != d.ID {
		t.Fatal("the OTP must be held against the registered device and its id returned")
	}
	if e := h.audit.entries[0]; e.ResourceType != "device" || e.ResourceID == nil || *e.ResourceID != d.ID {
		t.Fatalf("audit must reference the device, got %+v", e)
	}
}

func TestRequestOTP_DeviceFailureIssuesNoOTP(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	h.devices.err = errors.New("db down")
	if _, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"}); err == nil {
		t.Fatal("want error")
	}
	if len(h.otps.issued) != 0 || h.store.rollbacks != 1 {
		t.Fatalf("want rollback and no OTP, got issued=%v rollbacks=%d", h.otps.issued, h.store.rollbacks)
	}
}

func TestRequestOTP_RejectedRequestsRegisterNoDevice(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	h.svc.users = fakeUsers{taken: true}
	_, _ = h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	if len(h.devices.registered) != 0 {
		t.Fatal("no device may be registered for an already registered phone")
	}
}

// A phone in its cooldown is rejected before any database work: no
// transaction, no device row, no OTP.
func TestRequestOTP_RateLimitedPhoneTouchesNoDatabase(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	h.otps.reserveErr = models.NewAppError(models.CodeOTPResendCooldown).WithRetryAfter(30 * time.Second)
	_, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	wantAppError(t, err, models.CodeOTPResendCooldown)
	if len(h.devices.registered) != 0 || h.store.commits != 0 || h.store.rollbacks != 0 || len(h.otps.issued) != 0 {
		t.Fatalf("rate-limited request touched the database: devices=%d commits=%d rollbacks=%d", len(h.devices.registered), h.store.commits, h.store.rollbacks)
	}
}

func TestRequestOTP_RequiresDeviceInContext(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	ctx := c.NewContext(context.Background()).WithServiceProviderID(h.tenant)
	_, err := h.svc.RequestOTP(ctx, RequestOTPInput{PhoneNumber: "+923001234567"})
	wantAppError(t, err, models.CodeDeviceIDHeaderRequired)
}

// An internal failure after the phone's slot was reserved releases it, so
// the user can retry at once; a business rejection keeps the cooldown.
func TestRequestOTP_ReservationReleasedOnlyOnInternalFailure(t *testing.T) {
	h := newRegistrationHarness(devConfig())
	h.devices.err = errors.New("db down")
	if _, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"}); err == nil {
		t.Fatal("want error")
	}
	if len(h.otps.reserved) != 1 || len(h.otps.revoked) != 1 {
		t.Fatalf("internal failure must release the reservation: reserved=%v revoked=%v", h.otps.reserved, h.otps.revoked)
	}

	h = newRegistrationHarness(devConfig())
	h.svc.users = fakeUsers{taken: true}
	_, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"})
	wantAppError(t, err, models.CodePhoneAlreadyRegistered)
	if len(h.otps.reserved) != 1 || len(h.otps.revoked) != 0 {
		t.Fatalf("business rejection must keep the cooldown: reserved=%v revoked=%v", h.otps.reserved, h.otps.revoked)
	}

	h = newRegistrationHarness(devConfig())
	h.otps.issueErr = errors.New("redis down")
	if _, err := h.svc.RequestOTP(h.ctx(), RequestOTPInput{PhoneNumber: "+923001234567"}); err == nil || len(h.otps.revoked) != 1 {
		t.Fatalf("failed issue must release the reservation, got err=%v revoked=%v", err, h.otps.revoked)
	}
}

func TestMaskPhone(t *testing.T) {
	for in, want := range map[string]string{
		"+923001234567": "+92******4567",
		"+12345678":     "+12**5678",
		"+123456":       "****", // too short to keep both ends without revealing it all
		"":              "****",
	} {
		if got := utils.MaskPhone(in); got != want {
			t.Fatalf("MaskPhone(%q) = %q, want %q", in, got, want)
		}
	}
}
