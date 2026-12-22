package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"ofc-user-service/conf"
	c "ofc-user-service/context"
	"ofc-user-service/models"
	utils "ofc-user-service/utils"
)

// Unit tests for RegistrationService.Register (step 3) with fakes for every
// dependency. The SQL behind the fakes is covered by the integration tests.

type fakeRoles struct {
	role *models.Role
	err  error
}

func (f fakeRoles) GetActiveTenantRole(c.Context, uuid.UUID, string) (*models.Role, error) {
	return f.role, f.err
}

type fakeUserTypes struct {
	userType *models.UserType
	err      error
}

func (f fakeUserTypes) GetActiveTenantType(c.Context, uuid.UUID, string) (*models.UserType, error) {
	return f.userType, f.err
}

type fakeCountries struct {
	byCode map[string]*models.Country
	err    error
	asked  *[]string
}

func (f fakeCountries) GetActiveByAlpha2(_ c.Context, code string) (*models.Country, error) {
	if f.asked != nil {
		*f.asked = append(*f.asked, code)
	}
	return f.byCode[code], f.err
}

// fakeStatuses resolves names to ids; a name missing from ids is an error
// (as for an unseeded status).
type fakeStatuses map[string]int16

func (f fakeStatuses) IDByName(_ c.Context, name string) (int16, error) {
	if id, ok := f[name]; ok {
		return id, nil
	}
	return 0, errors.New("status " + name + " not seeded")
}

type fakePasswordTokens struct {
	issueErr error
	issued   []uuid.UUID // user ids
	ttls     []time.Duration
	token    string

	consumeUser *uuid.UUID
	consumeErr  error
	consumed    []string
}

func (f *fakePasswordTokens) Issue(_ c.Context, _, userID uuid.UUID, _ string, ttl time.Duration) (*IssuedPasswordToken, error) {
	if f.issueErr != nil {
		return nil, f.issueErr
	}
	f.issued, f.ttls = append(f.issued, userID), append(f.ttls, ttl)
	tok := f.token
	if tok == "" {
		tok = "set-password-token"
	}
	return &IssuedPasswordToken{Token: tok, ExpiresAt: time.Now().Add(ttl)}, nil
}

func (f *fakePasswordTokens) Consume(_ c.Context, token string) (*uuid.UUID, error) {
	f.consumed = append(f.consumed, token)
	return f.consumeUser, f.consumeErr
}

const regPhone = "+923001234567"

type registerHarness struct {
	*registrationHarness
	device    *models.Device
	created   *[]*models.User
	tokens    *fakePasswordTokens
	countries *[]string
	roleID    uuid.UUID
	typeID    uuid.UUID
	pkID      uuid.UUID
}

func newRegisterHarness(t *testing.T, config *conf.Config) *registerHarness {
	t.Helper()
	h := &registerHarness{
		registrationHarness: newRegistrationHarness(config),
		created:             &[]*models.User{},
		tokens:              &fakePasswordTokens{},
		countries:           &[]string{},
		roleID:              uuid.New(),
		typeID:              uuid.New(),
		pkID:                uuid.New(),
	}
	h.device = &models.Device{ID: uuid.New(), ClientDeviceID: testDevice.ClientDeviceID}
	h.devices.pending = h.device
	h.otps.verifiedRec = &VerifiedRecord{Purpose: OTPPurposeRegistration, SPID: h.tenant, Recipient: regPhone, DeviceID: h.device.ID}
	h.svc.users = fakeUsers{created: h.created}
	h.svc.roles = fakeRoles{role: &models.Role{ID: h.roleID}}
	h.svc.userTypes = fakeUserTypes{userType: &models.UserType{ID: h.typeID}}
	h.svc.countries = fakeCountries{byCode: map[string]*models.Country{"PK": {ID: h.pkID}}, asked: h.countries}
	h.svc.userStatuses = fakeStatuses{models.UserStatusActive: 7}
	h.svc.twoFactorStatuses = fakeStatuses{models.TwoFactorStatusDisabled: 3}
	h.svc.passwordTokens = h.tokens
	h.svc.passwordSetup = PasswordSetupPolicy{TokenTTL: time.Hour, LinkURL: "https://app.example.com/set-password"}
	return h
}

func (h *registerHarness) input() RegisterInput {
	return RegisterInput{
		Request: models.InputUserRequest{
			Token: "reg-token", PhoneNumber: regPhone, Email: "ali@example.com",
			Username: strPtr("ali.khan"), FirstName: strPtr("Ali"), LastName: strPtr("Khan"),
		},
		IPAddress: "10.0.0.1",
		UserAgent: "test-agent",
	}
}

func strPtr(s string) *string { return &s }

func (h *registerHarness) wantRolledBack(t *testing.T) {
	t.Helper()
	if h.store.commits != 0 || h.store.rollbacks != 1 {
		t.Fatalf("want rollback, got commits=%d rollbacks=%d", h.store.commits, h.store.rollbacks)
	}
	if h.otps.consumed != 0 {
		t.Fatal("the registration token must not be consumed on a rejected attempt")
	}
}

// ---- success ---------------------------------------------------------------

func TestRegister_ProductionCreatesUserAndSendsLink(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())

	res, err := h.svc.Register(h.ctx(), h.input())
	if err != nil {
		t.Fatal(err)
	}
	if len(*h.created) != 1 {
		t.Fatalf("want 1 user created, got %d", len(*h.created))
	}
	u := (*h.created)[0]
	if res.UserID != u.ID {
		t.Fatalf("response user %s, created %s", res.UserID, u.ID)
	}
	if u.ServiceProviderID != h.tenant || u.RoleID != h.roleID || *u.UserTypeID != h.typeID ||
		u.StatusID != 7 || u.TwoFactorStatusID != 3 || u.CountryID == nil || *u.CountryID != h.pkID {
		t.Fatalf("references not resolved: %+v", u)
	}
	if u.PhoneVerifiedAt == nil || *u.PhoneNumber != regPhone || u.Email != "ali@example.com" {
		t.Fatalf("profile / phone verification not set: %+v", u)
	}
	if u.PasswordHash != "" || u.PasswordUpdatedAt != nil {
		t.Fatal("registration is passwordless outside development")
	}
	if len(h.devices.activated) != 1 || h.devices.activated[0] != h.device.ID {
		t.Fatalf("pending device must be activated, got %v", h.devices.activated)
	}
	if len(h.tokens.issued) != 1 || h.tokens.issued[0] != u.ID || h.tokens.ttls[0] != time.Hour {
		t.Fatalf("set-password token not issued for the user: %+v", h.tokens)
	}
	if h.otps.consumed != 1 || h.store.commits != 1 {
		t.Fatalf("token consumed=%d commits=%d", h.otps.consumed, h.store.commits)
	}
	if len(h.sms.sent) != 1 || h.sms.sent[0] != regPhone {
		t.Fatalf("want the link SMSed to the verified phone, got %v", h.sms.sent)
	}
	if len(h.audit.entries) != 1 {
		t.Fatalf("want 1 audit entry, got %d", len(h.audit.entries))
	}
	ev := h.audit.entries[0]
	if ev.Action != "registration.completed" || *ev.ResourceID != u.ID || ev.Payload["link_sent"] != true ||
		ev.Payload["phone_number"] != utils.MaskPhone(regPhone) || ev.IPAddress != "10.0.0.1" {
		t.Fatalf("unexpected audit %+v", ev)
	}
}

func TestRegister_SMSFailureStillRegisters(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	h.sms.err = errors.New("provider down")

	res, err := h.svc.Register(h.ctx(), h.input())
	if err != nil || res == nil {
		t.Fatalf("the user exists after commit: want success, got %v", err)
	}
	if h.audit.entries[0].Payload["link_sent"] != false {
		t.Fatal("audit must record that the link was not sent")
	}
}

func TestRegister_AuditFailureAfterCommitIsNotAnError(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	h.audit.err = errors.New("audit down")

	if _, err := h.svc.Register(h.ctx(), h.input()); err != nil {
		t.Fatalf("audit runs after commit and is best effort, got %v", err)
	}
	if h.store.commits != 1 {
		t.Fatal("registration must be committed")
	}
}

func TestRegister_DevelopmentSetsDefaultPasswordAndSkipsSMS(t *testing.T) {
	h := newRegisterHarness(t, devConfig())

	if _, err := h.svc.Register(h.ctx(), h.input()); err != nil {
		t.Fatal(err)
	}
	u := (*h.created)[0]
	ok, err := utils.VerifyPassword("Password@123", u.PasswordHash)
	if err != nil || !ok || u.PasswordAlgo != utils.PasswordAlgoArgon2id || u.PasswordUpdatedAt == nil {
		t.Fatalf("development default password not set: ok=%v err=%v %+v", ok, err, u)
	}
	if len(h.sms.sent) != 0 {
		t.Fatal("development must not send SMS")
	}
	if len(h.tokens.issued) != 1 {
		t.Fatal("a set-password token is still issued in development")
	}
}

func TestRegister_CountryFromPhone(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	in := h.input()
	in.Request.PhoneNumber = "+12025550123"
	h.otps.verifiedRec.Recipient = in.Request.PhoneNumber

	_, err := h.svc.Register(h.ctx(), in)
	wantAppError(t, err, models.CodeInvalidCountryCode) // US not active in the fake
	if len(*h.countries) != 1 || (*h.countries)[0] != "US" {
		t.Fatalf("want country looked up by the phone's region, got %v", *h.countries)
	}
	h.wantRolledBack(t)
}

// ---- rejections before any database work -------------------------------------

func TestRegister_RequiresTenantAndDevice(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	_, err := h.svc.Register(c.NewContext(h.ctx().Context()), h.input())
	wantAppError(t, err, models.CodeServiceProviderHeaderRequired)

	_, err = h.svc.Register(c.NewContext(h.ctx().Context()).WithServiceProviderID(h.tenant), h.input())
	wantAppError(t, err, models.CodeDeviceIDHeaderRequired)
}

func TestRegister_InvalidRegistrationToken(t *testing.T) {
	cases := map[string]func(h *registerHarness){
		"unknown, expired or used": func(h *registerHarness) { h.otps.verifiedRec = nil },
		"other purpose":            func(h *registerHarness) { h.otps.verifiedRec.Purpose = "PASSWORD_RESET" },
		"other tenant":             func(h *registerHarness) { h.otps.verifiedRec.SPID = uuid.New() },
		"other phone":              func(h *registerHarness) { h.otps.verifiedRec.Recipient = "+923009999999" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newRegisterHarness(t, prodConfig())
			mutate(h)
			_, err := h.svc.Register(h.ctx(), h.input())
			wantAppError(t, err, models.CodeInvalidRegistrationToken)
			if h.store.commits+h.store.rollbacks != 0 || len(*h.created) != 0 {
				t.Fatal("an invalid token must be rejected before any database work")
			}
		})
	}
}

func TestRegister_TokenLookupFailure(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	h.otps.getVerifiedErr = errors.New("redis down")
	if _, err := h.svc.Register(h.ctx(), h.input()); err == nil || isAppError(err) {
		t.Fatalf("want internal error, got %v", err)
	}
}

// ---- rejections inside the transaction (rolled back, token kept) -------------

func TestRegister_RejectionsRollBackAndKeepToken(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(h *registerHarness)
		want   *models.ResponseCode // nil = internal error
	}{
		{"tenant not active", func(h *registerHarness) {
			h.svc.serviceProviders = fakeTenants{sp: &models.ServiceProvider{ID: h.tenant, StatusID: spSuspended}}
		}, &models.CodeServiceProviderNotFound},
		{"tenant lookup fails", func(h *registerHarness) { h.svc.serviceProviders = failingTenants{} }, nil},
		{"device lookup fails", func(h *registerHarness) { h.devices.getErr = errors.New("db down") }, nil},
		{"no pending device", func(h *registerHarness) { h.devices.pending = nil }, &models.CodeInvalidRegistrationToken},
		{"pending device is not the verified one", func(h *registerHarness) {
			h.devices.pending = &models.Device{ID: uuid.New(), ClientDeviceID: testDevice.ClientDeviceID}
		}, &models.CodeInvalidRegistrationToken},
		{"role lookup fails", func(h *registerHarness) { h.svc.roles = fakeRoles{err: errors.New("db")} }, nil},
		{"tenant has no CUSTOMER role", func(h *registerHarness) { h.svc.roles = fakeRoles{} }, nil},
		{"user type lookup fails", func(h *registerHarness) { h.svc.userTypes = fakeUserTypes{err: errors.New("db")} }, nil},
		{"tenant has no CUSTOMER user type", func(h *registerHarness) { h.svc.userTypes = fakeUserTypes{} }, nil},
		{"user status not seeded", func(h *registerHarness) { h.svc.userStatuses = fakeStatuses{} }, nil},
		{"two-factor status not seeded", func(h *registerHarness) { h.svc.twoFactorStatuses = fakeStatuses{} }, nil},
		{"country lookup fails", func(h *registerHarness) { h.svc.countries = fakeCountries{err: errors.New("db")} }, nil},
		{"country not active", func(h *registerHarness) { h.svc.countries = fakeCountries{} }, &models.CodeInvalidCountryCode},
		{"phone already registered", func(h *registerHarness) {
			h.svc.users = fakeUsers{createErr: models.NewAppError(models.CodePhoneAlreadyRegistered)}
		}, &models.CodePhoneAlreadyRegistered},
		{"email already registered", func(h *registerHarness) {
			h.svc.users = fakeUsers{createErr: models.NewAppError(models.CodeEmailAlreadyRegistered)}
		}, &models.CodeEmailAlreadyRegistered},
		{"username taken", func(h *registerHarness) {
			h.svc.users = fakeUsers{createErr: models.NewAppError(models.CodeUsernameTaken)}
		}, &models.CodeUsernameTaken},
		{"user insert fails", func(h *registerHarness) { h.svc.users = fakeUsers{createErr: errors.New("db")} }, nil},
		{"device activation fails", func(h *registerHarness) { h.devices.activateErr = errors.New("db") }, nil},
		{"device no longer pending", func(h *registerHarness) { h.devices.notActivated = true }, &models.CodeInvalidRegistrationToken},
		{"password token issue fails", func(h *registerHarness) { h.tokens.issueErr = errors.New("db") }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRegisterHarness(t, prodConfig())
			tc.mutate(h)

			res, err := h.svc.Register(h.ctx(), h.input())
			if res != nil {
				t.Fatalf("want no result, got %+v", res)
			}
			if tc.want == nil {
				if _, isAppErr := models.AsAppError(err); err == nil || isAppErr {
					t.Fatalf("want internal error, got %v", err)
				}
			} else {
				wantAppError(t, err, *tc.want)
			}
			h.wantRolledBack(t)
			if len(h.sms.sent) != 0 || len(h.audit.entries) != 0 {
				t.Fatal("nothing is sent or audited for a rejected attempt")
			}
		})
	}
}

func TestRegister_TokenConsumedConcurrently(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	h.otps.notConsumed = true

	_, err := h.svc.Register(h.ctx(), h.input())
	wantAppError(t, err, models.CodeInvalidRegistrationToken)
	if h.store.commits != 0 || h.store.rollbacks != 1 {
		t.Fatal("losing the token race must roll back the user")
	}
}

func TestRegister_TokenConsumeFailure(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	h.otps.consumeErr = errors.New("redis down")

	if _, err := h.svc.Register(h.ctx(), h.input()); err == nil {
		t.Fatal("want error")
	}
	if h.store.rollbacks != 1 {
		t.Fatal("must roll back")
	}
}

func TestRegister_CommitFailure(t *testing.T) {
	h := newRegisterHarness(t, prodConfig())
	h.store.commitErr = errors.New("commit failed")

	if _, err := h.svc.Register(h.ctx(), h.input()); err == nil || !strings.Contains(err.Error(), "commit") {
		t.Fatalf("want commit error, got %v", err)
	}
	if len(h.sms.sent) != 0 {
		t.Fatal("no SMS when the user was not committed")
	}
}

func TestRegister_UnparsablePhoneIsInternal(t *testing.T) {
	// Handlers validate the phone first; the service still fails safely.
	h := newRegisterHarness(t, prodConfig())
	in := h.input()
	in.Request.PhoneNumber = "+99912345678"
	h.otps.verifiedRec.Recipient = in.Request.PhoneNumber

	if _, err := h.svc.Register(h.ctx(), in); err == nil {
		t.Fatal("want error for a phone with an invalid country code")
	}
	h.wantRolledBack(t)
}

// failingTenants fails the tenant lookup.
type failingTenants struct{}

func (failingTenants) GetActiveByID(c.Context, uuid.UUID) (*models.ServiceProvider, error) {
	return nil, errors.New("db down")
}

func isAppError(err error) bool {
	_, ok := models.AsAppError(err)
	return ok
}
