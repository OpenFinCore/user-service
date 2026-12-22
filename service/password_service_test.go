package service

import (
	"context"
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

// Unit tests for PasswordService (forget-password and set-password) with
// fakes; the SQL is covered by the integration tests.

type fakePwUsers struct {
	user    *models.User
	findErr error

	setErr     error
	notUpdated bool
	setFor     []uuid.UUID
	setHash    string
	setAlgo    string
}

func (f *fakePwUsers) FindByPhone(c.Context, uuid.UUID, string) (*models.User, error) {
	return f.user, f.findErr
}

func (f *fakePwUsers) SetPassword(_ c.Context, userID uuid.UUID, hash, algo string) (bool, error) {
	if f.setErr != nil {
		return false, f.setErr
	}
	f.setFor, f.setHash, f.setAlgo = append(f.setFor, userID), hash, algo
	return !f.notUpdated, nil
}

const (
	pwActive    int16 = 2
	pwSuspended int16 = 4
	pwPhone           = "+923001234567"
)

type passwordHarness struct {
	svc    *PasswordService
	store  *fakeStore
	users  *fakePwUsers
	tokens *fakePasswordTokens
	limits *fakeOTPs
	audit  *fakeAudit
	sms    *fakeSMS
	tenant uuid.UUID
	userID uuid.UUID
}

func newPasswordHarness(config *conf.Config) *passwordHarness {
	if config.PasswordSetup.TokenTTLSeconds == 0 {
		config.PasswordSetup.TokenTTLSeconds = 3600
	}
	config.PasswordSetup.LinkURL = "https://app.example.com/set-password"
	h := &passwordHarness{
		store: &fakeStore{}, tokens: &fakePasswordTokens{}, limits: &fakeOTPs{}, audit: &fakeAudit{}, sms: &fakeSMS{},
		tenant: uuid.New(), userID: uuid.New(),
	}
	h.users = &fakePwUsers{user: &models.User{ID: h.userID, StatusID: pwActive}}
	h.svc = &PasswordService{
		store:            h.store,
		serviceProviders: fakeTenants{sp: &models.ServiceProvider{ID: h.tenant, StatusID: spActive}},
		users:            h.users,
		userStatuses:     fakeStatuses{models.UserStatusActive: pwActive},
		tokens:           h.tokens,
		limits:           h.limits,
		audit:            h.audit,
		sms:              h.sms,
		config:           config,
	}
	return h
}

func (h *passwordHarness) ctx() c.Context {
	return c.NewContext(context.Background()).WithServiceProviderID(h.tenant).WithSession("test")
}

func (h *passwordHarness) forget() (*ForgetPasswordResult, error) {
	return h.svc.ForgetPassword(h.ctx(), ForgetPasswordInput{PhoneNumber: pwPhone, IPAddress: "10.0.0.1", UserAgent: "ua"})
}

// ---- forget-password ------------------------------------------------------

func TestForgetPassword_ProductionSendsLink(t *testing.T) {
	h := newPasswordHarness(prodConfig())

	res, err := h.forget()
	if err != nil {
		t.Fatal(err)
	}
	if res.Token != nil {
		t.Fatal("the token is never returned outside development")
	}
	if len(h.limits.reserved) != 1 || h.limits.reserved[0] != pwPhone {
		t.Fatalf("the phone must be rate limited first, got %v", h.limits.reserved)
	}
	if len(h.tokens.issued) != 1 || h.tokens.issued[0] != h.userID || h.tokens.ttls[0] != time.Hour {
		t.Fatalf("token not issued for the user: %+v", h.tokens)
	}
	if h.store.commits != 1 || len(h.sms.sent) != 1 || h.sms.sent[0] != pwPhone {
		t.Fatalf("commits=%d sms=%v", h.store.commits, h.sms.sent)
	}
	ev := h.audit.entries[0]
	if ev.Action != "password.link_requested" || *ev.ResourceID != h.userID || ev.Payload["phone_number"] != utils.MaskPhone(pwPhone) {
		t.Fatalf("unexpected audit %+v", ev)
	}
	if len(h.limits.revoked) != 0 {
		t.Fatal("a successful request keeps the cooldown")
	}
}

func TestForgetPassword_DevelopmentReturnsTokenWithoutSMS(t *testing.T) {
	h := newPasswordHarness(devConfig())

	res, err := h.forget()
	if err != nil {
		t.Fatal(err)
	}
	if res.Token == nil || *res.Token != "set-password-token" || len(h.sms.sent) != 0 {
		t.Fatalf("development: want token in result and no SMS, got %v / %v", res.Token, h.sms.sent)
	}
}

// Unknown, inactive users get the same answer, nothing issued or sent.
func TestForgetPassword_NoActiveUserLooksTheSame(t *testing.T) {
	cases := map[string]func(h *passwordHarness){
		"unknown phone":  func(h *passwordHarness) { h.users.user = nil },
		"suspended user": func(h *passwordHarness) { h.users.user.StatusID = pwSuspended },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newPasswordHarness(devConfig())
			mutate(h)

			res, err := h.forget()
			if err != nil || res == nil || res.Token != nil {
				t.Fatalf("want empty success, got %+v, %v", res, err)
			}
			if len(h.tokens.issued)+len(h.sms.sent)+len(h.audit.entries) != 0 {
				t.Fatal("nothing must be issued, sent or audited")
			}
			if len(h.limits.revoked) != 0 {
				t.Fatal("the cooldown is kept, so probing is rate limited too")
			}
		})
	}
}

func TestForgetPassword_RateLimited(t *testing.T) {
	h := newPasswordHarness(prodConfig())
	h.limits.reserveErr = models.NewAppError(models.CodeOTPResendCooldown).WithRetryAfter(time.Minute)

	_, err := h.forget()
	wantAppError(t, err, models.CodeOTPResendCooldown)
	if h.store.commits+h.store.rollbacks != 0 {
		t.Fatal("rate limiting happens before any database work")
	}
}

func TestForgetPassword_RequiresTenant(t *testing.T) {
	h := newPasswordHarness(prodConfig())
	_, err := h.svc.ForgetPassword(c.NewContext(context.Background()), ForgetPasswordInput{PhoneNumber: pwPhone})
	wantAppError(t, err, models.CodeServiceProviderHeaderRequired)
}

func TestForgetPassword_TenantNotActiveKeepsCooldown(t *testing.T) {
	h := newPasswordHarness(prodConfig())
	h.svc.serviceProviders = fakeTenants{sp: &models.ServiceProvider{ID: h.tenant, StatusID: spSuspended}}

	_, err := h.forget()
	wantAppError(t, err, models.CodeServiceProviderNotFound)
	if len(h.limits.revoked) != 0 {
		t.Fatal("a business rejection keeps the cooldown")
	}
}

// Internal failures roll back and release the phone's slot so the user can
// retry straight away.
func TestForgetPassword_InternalFailuresReleaseSlot(t *testing.T) {
	cases := map[string]func(h *passwordHarness){
		"tenant lookup":     func(h *passwordHarness) { h.svc.serviceProviders = failingTenants{} },
		"user lookup":       func(h *passwordHarness) { h.users.findErr = errors.New("db") },
		"status not seeded": func(h *passwordHarness) { h.svc.userStatuses = fakeStatuses{} },
		"token issue":       func(h *passwordHarness) { h.tokens.issueErr = errors.New("db") },
		"audit":             func(h *passwordHarness) { h.audit.err = errors.New("db") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			h := newPasswordHarness(prodConfig())
			mutate(h)

			if _, err := h.forget(); err == nil || isAppError(err) {
				t.Fatalf("want internal error, got %v", err)
			}
			if h.store.rollbacks != 1 || len(h.sms.sent) != 0 {
				t.Fatalf("want rollback and no SMS: rollbacks=%d sms=%v", h.store.rollbacks, h.sms.sent)
			}
			if len(h.limits.revoked) != 1 {
				t.Fatal("an internal failure must release the phone's slot")
			}
		})
	}
}

func TestForgetPassword_SMSFailureLooksTheSameAndReleasesSlot(t *testing.T) {
	h := newPasswordHarness(prodConfig())
	h.sms.err = errors.New("provider down")

	res, err := h.forget()
	if err != nil || res == nil || res.Token != nil {
		t.Fatalf("want the same empty success, got %+v, %v", res, err)
	}
	if len(h.limits.revoked) != 1 {
		t.Fatal("a failed send must release the slot so the user can ask again")
	}
}

// ---- set-password ---------------------------------------------------------

func (h *passwordHarness) set(token, password string) error {
	return h.svc.SetPassword(h.ctx(), SetPasswordInput{Token: token, Password: password, IPAddress: "10.0.0.1", UserAgent: "ua"})
}

func TestSetPassword_StoresHashAndAudits(t *testing.T) {
	h := newPasswordHarness(prodConfig())
	h.tokens.consumeUser = &h.userID

	if err := h.set("tok", "New#Password1"); err != nil {
		t.Fatal(err)
	}
	if len(h.tokens.consumed) != 1 || h.tokens.consumed[0] != "tok" {
		t.Fatalf("token not consumed: %v", h.tokens.consumed)
	}
	if len(h.users.setFor) != 1 || h.users.setFor[0] != h.userID || h.users.setAlgo != utils.PasswordAlgoArgon2id {
		t.Fatalf("password not set for the token's user: %+v", h.users)
	}
	if ok, err := utils.VerifyPassword("New#Password1", h.users.setHash); err != nil || !ok {
		t.Fatal("the stored hash must verify the new password")
	}
	if strings.Contains(h.users.setHash, "New#Password1") {
		t.Fatal("the plain password must never be stored")
	}
	if h.store.commits != 1 || len(h.audit.entries) != 1 || h.audit.entries[0].Action != "password.set" {
		t.Fatalf("commits=%d audit=%+v", h.store.commits, h.audit.entries)
	}
}

func TestSetPassword_RequiresTenant(t *testing.T) {
	h := newPasswordHarness(prodConfig())
	err := h.svc.SetPassword(c.NewContext(context.Background()), SetPasswordInput{Token: "t", Password: "Password@123"})
	wantAppError(t, err, models.CodeServiceProviderHeaderRequired)
}

func TestSetPassword_Rejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(h *passwordHarness)
		want   *models.ResponseCode // nil = internal
	}{
		{"unknown, expired, used or superseded token", func(h *passwordHarness) { h.tokens.consumeUser = nil }, &models.CodeInvalidPasswordToken},
		{"token consume fails", func(h *passwordHarness) { h.tokens.consumeErr = errors.New("db") }, nil},
		{"user deleted since the link was issued", func(h *passwordHarness) { h.users.notUpdated = true }, &models.CodeInvalidPasswordToken},
		{"password update fails", func(h *passwordHarness) { h.users.setErr = errors.New("db") }, nil},
		{"audit fails", func(h *passwordHarness) { h.audit.err = errors.New("db") }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newPasswordHarness(prodConfig())
			h.tokens.consumeUser = &h.userID
			tc.mutate(h)

			err := h.set("tok", "New#Password1")
			if tc.want == nil {
				if err == nil || isAppError(err) {
					t.Fatalf("want internal error, got %v", err)
				}
			} else {
				wantAppError(t, err, *tc.want)
			}
			if h.store.commits != 0 || h.store.rollbacks != 1 {
				t.Fatal("a failed set-password must roll back (the token stays unused)")
			}
		})
	}
}
