package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/utils"
)

// Unit tests for LoginService with a fake for every dependency: method
// dispatch, every PASSWORD outcome, the attempt bookkeeping (reserve,
// release on internal failure, reset on success) and every step of the
// success transaction failing.

const (
	loginPhone    = "+923001234567"
	loginPassword = "Correct#Pass1"
	loginIP       = "203.0.113.7"
	loginUA       = "ofc-app/1.0"
)

var errDB = errors.New("db down")

// loginPasswordHash is hashed once: argon2id is deliberately slow.
var loginPasswordHash = sync.OnceValue(func() string {
	h, err := utils.HashPassword(loginPassword)
	if err != nil {
		panic(err)
	}
	return h
})

// ---- fakes ---------------------------------------------------------------

type fakeLoginUsers struct {
	user       *models.User
	findErr    error
	failErr    error
	successErr error

	failedCalls  int
	successCalls int
	gotIP        string
}

func (f *fakeLoginUsers) FindByPhone(context c.Context, _ uuid.UUID, phone string) (*models.User, error) {
	if f.findErr != nil {
		return nil, f.findErr
	}
	if f.user == nil || f.user.PhoneNumber == nil || *f.user.PhoneNumber != phone {
		return nil, nil
	}
	return f.user, nil
}

func (f *fakeLoginUsers) RecordFailedLogin(c.Context, uuid.UUID) (int, error) {
	f.failedCalls++
	if f.failErr != nil {
		return 0, f.failErr
	}
	return f.failedCalls, nil
}

func (f *fakeLoginUsers) RecordSuccessfulLogin(_ c.Context, _ uuid.UUID, ip string) error {
	f.successCalls++
	f.gotIP = ip
	return f.successErr
}

type fakeLoginDevices struct {
	err error
	got models.Device
	id  uuid.UUID
}

func (f *fakeLoginDevices) UpsertForUser(_ c.Context, spID, userID uuid.UUID, info models.Device) (*models.Device, error) {
	f.got = info
	if f.err != nil {
		return nil, f.err
	}
	info.ID, info.ServiceProviderID, info.UserID = f.id, spID, &userID
	return &info, nil
}

type fakeLoginSessions struct {
	revoked   []uuid.UUID
	revokeErr error
	startErr  error

	revokedDevice uuid.UUID
	started       *StartSessionInput
	sessionID     uuid.UUID
}

func (f *fakeLoginSessions) Start(_ c.Context, in StartSessionInput) (*models.UserSession, error) {
	if f.startErr != nil {
		return nil, f.startErr
	}
	f.started = &in
	return &models.UserSession{ID: f.sessionID, ServiceProviderID: in.TenantID, UserID: in.UserID, ExpiresAt: in.ExpiresAt}, nil
}

func (f *fakeLoginSessions) RevokeActiveForDevice(_ c.Context, _, deviceID uuid.UUID) ([]uuid.UUID, error) {
	f.revokedDevice = deviceID
	if f.revokeErr != nil {
		return nil, f.revokeErr
	}
	return f.revoked, nil
}

type fakeLoginRefreshTokens struct {
	issueErr  error
	revokeErr error

	revokedFor []uuid.UUID
	issued     bool
	gotSession uuid.UUID
	gotExpires time.Time
}

func (f *fakeLoginRefreshTokens) Issue(_ c.Context, _, sessionID uuid.UUID, expiresAt time.Time) (*IssuedRefreshToken, error) {
	if f.issueErr != nil {
		return nil, f.issueErr
	}
	f.issued, f.gotSession, f.gotExpires = true, sessionID, expiresAt
	return &IssuedRefreshToken{Token: "refresh-token", ExpiresAt: expiresAt}, nil
}

func (f *fakeLoginRefreshTokens) RevokeForSessions(_ c.Context, ids []uuid.UUID) error {
	f.revokedFor = ids
	return f.revokeErr
}

type fakeLoginAttempts struct {
	attempt    int // returned by Reserve (default 1)
	max        int // LockIfExhausted locks at attempt >= max (0: never)
	reserveErr error
	lockErr    error
	releaseErr error
	resetErr   error

	reserved, released, reset, lockChecks int
}

func (f *fakeLoginAttempts) Reserve(c.Context, uuid.UUID, string) (int, error) {
	if f.reserveErr != nil {
		return 0, f.reserveErr
	}
	f.reserved++
	if f.attempt == 0 {
		return 1, nil
	}
	return f.attempt, nil
}

func (f *fakeLoginAttempts) LockIfExhausted(_ c.Context, _ uuid.UUID, _ string, attempt int) error {
	f.lockChecks++
	if f.lockErr != nil {
		return f.lockErr
	}
	if f.max > 0 && attempt >= f.max {
		return models.NewAppError(models.CodeAccountLocked).WithRetryAfter(15 * time.Minute)
	}
	return nil
}

func (f *fakeLoginAttempts) Release(c.Context, uuid.UUID, string) error {
	f.released++
	return f.releaseErr
}

func (f *fakeLoginAttempts) Reset(c.Context, uuid.UUID, string) error {
	f.reset++
	return f.resetErr
}

type fakeAccessSigner struct {
	err error
	got AccessTokenSubject
	now time.Time
}

func (f *fakeAccessSigner) SignAccess(sub AccessTokenSubject) (string, time.Time, error) {
	f.got = sub
	if f.err != nil {
		return "", time.Time{}, f.err
	}
	return "access-token", f.now.Add(15 * time.Minute), nil
}

// failingCommitStore fails the n-th commit (1-based); the others succeed.
type failingCommitStore struct {
	fakeStore
	failOn, commitCalls int
}

func (s *failingCommitStore) CommitTx(ctx c.Context) error {
	s.commitCalls++
	if s.commitCalls == s.failOn {
		return errDB
	}
	return s.fakeStore.CommitTx(ctx)
}

// ---- harness -------------------------------------------------------------

const (
	userActive    int16 = 1
	userSuspended int16 = 4
)

type loginHarness struct {
	svc      *LoginService
	store    *fakeStore
	users    *fakeLoginUsers
	devices  *fakeLoginDevices
	sessions *fakeLoginSessions
	refresh  *fakeLoginRefreshTokens
	attempts *fakeLoginAttempts
	signer   *fakeAccessSigner
	audit    *fakeAudit
	tenant   uuid.UUID
	user     *models.User
	now      time.Time
}

func newLoginHarness(t *testing.T) *loginHarness {
	t.Helper()
	phone := loginPhone
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	h := &loginHarness{
		store:    &fakeStore{},
		devices:  &fakeLoginDevices{id: uuid.New()},
		sessions: &fakeLoginSessions{sessionID: uuid.New()},
		refresh:  &fakeLoginRefreshTokens{},
		attempts: &fakeLoginAttempts{},
		signer:   &fakeAccessSigner{now: now},
		audit:    &fakeAudit{},
		tenant:   uuid.New(),
		now:      now,
		user: &models.User{
			ID: uuid.New(), RoleID: uuid.New(), PhoneNumber: &phone,
			PasswordHash: loginPasswordHash(), StatusID: userActive,
		},
	}
	h.users = &fakeLoginUsers{user: h.user}
	h.svc = &LoginService{
		store:            h.store,
		serviceProviders: fakeTenants{sp: &models.ServiceProvider{ID: h.tenant, StatusID: spActive}},
		users:            h.users,
		userStatuses:     fakeStatuses{models.UserStatusActive: userActive},
		devices:          h.devices,
		sessions:         h.sessions,
		refreshTokens:    h.refresh,
		tokens:           h.signer,
		attempts:         h.attempts,
		audit:            h.audit,
		policy:           LoginPolicy{SessionTTL: 30 * 24 * time.Hour, RefreshTokenTTL: 30 * 24 * time.Hour},
		dummyHash:        loginPasswordHashDummy(),
		hashSlots:        make(chan struct{}, 2),
		hashWait:         time.Second,
		now:              func() time.Time { return now },
	}
	h.svc.methods = map[string]loginMethod{models.PasswordTypePassword: h.svc.loginWithPassword}
	return h
}

// loginPasswordHashDummy stands in for the startup dummy hash (a hash of a
// password nobody knows).
var loginPasswordHashDummy = sync.OnceValue(func() string {
	h, err := utils.HashPassword(uuid.NewString())
	if err != nil {
		panic(err)
	}
	return h
})

func (h *loginHarness) ctx() c.Context {
	return c.NewContext(context.Background()).WithServiceProviderID(h.tenant).WithDeviceMetaData(testDevice).WithSession("test")
}

func passwordInput(password string) LoginInput {
	return LoginInput{PhoneNumber: loginPhone, Password: password, PasswordType: models.PasswordTypePassword, IPAddress: loginIP, UserAgent: loginUA}
}

func (h *loginHarness) login(password string) (*models.LoginResponse, error) {
	return h.svc.Login(h.ctx(), passwordInput(password))
}

// wantNoSession asserts no session or token was handed out.
func (h *loginHarness) wantNoSession(t *testing.T, res *models.LoginResponse) {
	t.Helper()
	if res != nil {
		t.Fatalf("want no response, got %+v", res)
	}
	if h.refresh.issued || h.attempts.reset != 0 {
		t.Fatalf("no refresh token / reset expected (issued=%v reset=%d)", h.refresh.issued, h.attempts.reset)
	}
}

// ---- dispatch ------------------------------------------------------------

func TestLogin_RequiresTenantAndDevice(t *testing.T) {
	h := newLoginHarness(t)

	_, err := h.svc.Login(c.NewContext(context.Background()).WithDeviceMetaData(testDevice), passwordInput(loginPassword))
	wantAppError(t, err, models.CodeServiceProviderHeaderRequired)

	_, err = h.svc.Login(c.NewContext(context.Background()).WithServiceProviderID(h.tenant), passwordInput(loginPassword))
	wantAppError(t, err, models.CodeDeviceIDHeaderRequired)

	if h.attempts.reserved != 0 {
		t.Fatal("no attempt may be reserved before the headers are known")
	}
}

func TestLogin_UnknownPasswordType(t *testing.T) {
	h := newLoginHarness(t)
	in := passwordInput(loginPassword)
	in.PasswordType = "PIN"
	_, err := h.svc.Login(h.ctx(), in)
	wantAppError(t, err, models.CodeInvalidPasswordType)
	if h.attempts.reserved != 0 {
		t.Fatal("an unknown type must not touch the lockout")
	}
}

func TestLogin_KnownButUnimplementedMethod(t *testing.T) {
	h := newLoginHarness(t)
	_, err := h.svc.Login(h.ctx(), LoginInput{PhoneNumber: loginPhone, PasswordType: models.PasswordTypeBiometric})
	wantAppError(t, err, models.CodeLoginMethodNotAvailable)
	if h.attempts.reserved != 0 || h.store.commits != 0 {
		t.Fatal("an unavailable method must do no work")
	}
}

func TestLogin_DispatchesToRegisteredMethod(t *testing.T) {
	h := newLoginHarness(t)
	var gotSP uuid.UUID
	var gotDevice models.DeviceHeaders
	want := &models.LoginResponse{Challenge: &models.LoginChallenge{ChallengeID: "challenge"}}
	h.svc.methods[models.PasswordTypeBiometric] = func(_ c.Context, spID uuid.UUID, d models.DeviceHeaders, _ LoginInput) (*models.LoginResponse, error) {
		gotSP, gotDevice = spID, d
		return want, nil
	}
	res, err := h.svc.Login(h.ctx(), LoginInput{PhoneNumber: loginPhone, PasswordType: models.PasswordTypeBiometric})
	if err != nil || res != want {
		t.Fatalf("want the method's response, got %+v %v", res, err)
	}
	if gotSP != h.tenant || gotDevice.ClientDeviceID != testDevice.ClientDeviceID {
		t.Fatalf("method got tenant %s device %+v", gotSP, gotDevice)
	}
}

func TestNewLoginService_RegistersPasswordOnly(t *testing.T) {
	s := NewLoginService(&fakeStore{}, nil, nil, nil, nil, nil, nil, nil, nil, nil, LoginPolicy{})
	if _, ok := s.methods[models.PasswordTypePassword]; !ok {
		t.Fatal("PASSWORD must be registered")
	}
	if _, ok := s.methods[models.PasswordTypeBiometric]; ok {
		t.Fatal("BIOMETRIC is not implemented yet")
	}
	if !strings.HasPrefix(s.dummyHash, "$argon2id$") || s.now == nil {
		t.Fatalf("dummy hash / clock not set: %q", s.dummyHash)
	}
	ok, err := utils.VerifyPassword("", s.dummyHash)
	if err != nil || ok {
		t.Fatalf("dummy hash must be valid and match nothing guessable: %v %v", ok, err)
	}
}

// ---- PASSWORD: success ---------------------------------------------------

func TestLoginPassword_Success(t *testing.T) {
	h := newLoginHarness(t)
	old := []uuid.UUID{uuid.New()}
	h.sessions.revoked = old

	res, err := h.login(loginPassword)
	if err != nil {
		t.Fatal(err)
	}

	if res.Tokens == nil {
		t.Fatalf("want tokens, got %+v", res)
	}
	tok := res.Tokens
	if tok.AccessToken != "access-token" || tok.TokenType != "Bearer" || tok.ExpiresIn != 900 ||
		tok.RefreshToken != "refresh-token" || tok.RefreshExpiresIn != int64((30*24*time.Hour)/time.Second) {
		t.Fatalf("unexpected tokens %+v", tok)
	}
	if res.Challenge != nil {
		t.Fatal("PASSWORD never returns a challenge")
	}

	// Bookkeeping.
	if h.attempts.reserved != 1 || h.attempts.reset != 1 || h.attempts.released != 0 || h.attempts.lockChecks != 0 {
		t.Fatalf("attempts %+v", h.attempts)
	}
	if h.users.successCalls != 1 || h.users.gotIP != loginIP || h.users.failedCalls != 0 {
		t.Fatalf("users %+v", h.users)
	}
	if h.store.commits != 2 || h.store.rollbacks != 0 {
		t.Fatalf("want read + write tx committed, got commits=%d rollbacks=%d", h.store.commits, h.store.rollbacks)
	}

	// Device from headers + network details.
	d := h.devices.got
	if d.ClientDeviceID != testDevice.ClientDeviceID || d.DeviceType != testDevice.DeviceType ||
		d.OSName == nil || *d.OSName != "Android" || d.DeviceName != nil ||
		d.IPAddress == nil || *d.IPAddress != loginIP || d.UserAgent == nil || *d.UserAgent != loginUA {
		t.Fatalf("device %+v", d)
	}

	// Previous session on this device revoked with its refresh tokens.
	if h.sessions.revokedDevice != h.devices.id || len(h.refresh.revokedFor) != 1 || h.refresh.revokedFor[0] != old[0] {
		t.Fatalf("revoke: device %s tokens %v", h.sessions.revokedDevice, h.refresh.revokedFor)
	}

	// New session and its refresh token.
	st := h.sessions.started
	if st == nil || st.TenantID != h.tenant || st.UserID != h.user.ID || st.DeviceID != h.devices.id ||
		st.IPAddress != loginIP || st.UserAgent != loginUA || !st.ExpiresAt.Equal(h.now.Add(30*24*time.Hour)) {
		t.Fatalf("session %+v", st)
	}
	if h.refresh.gotSession != h.sessions.sessionID || !h.refresh.gotExpires.Equal(st.ExpiresAt) {
		t.Fatalf("refresh token for %s until %s", h.refresh.gotSession, h.refresh.gotExpires)
	}

	// Access token subject.
	want := AccessTokenSubject{UserID: h.user.ID, TenantID: h.tenant, SessionID: h.sessions.sessionID, RoleID: h.user.RoleID}
	if h.signer.got != want {
		t.Fatalf("signed %+v, want %+v", h.signer.got, want)
	}

	// Audit: masked phone, device, actor.
	if len(h.audit.entries) != 1 {
		t.Fatalf("want 1 audit entry, got %+v", h.audit.entries)
	}
	e := h.audit.entries[0]
	if e.Action != "login.succeeded" || e.ResourceType != "user" || *e.ResourceID != h.user.ID ||
		e.Payload["phone_number"] != utils.MaskPhone(loginPhone) || e.Payload["client_device_id"] != testDevice.ClientDeviceID ||
		e.IPAddress != loginIP || e.UserAgent != loginUA {
		t.Fatalf("audit %+v", e)
	}
}

func TestLoginPassword_RefreshTokenNeverOutlivesSession(t *testing.T) {
	h := newLoginHarness(t)
	h.svc.policy = LoginPolicy{SessionTTL: time.Hour, RefreshTokenTTL: 48 * time.Hour}
	res, err := h.login(loginPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !h.refresh.gotExpires.Equal(h.now.Add(time.Hour)) || res.Tokens.RefreshExpiresIn != 3600 {
		t.Fatalf("refresh expiry %s (%d s), want capped at the session", h.refresh.gotExpires, res.Tokens.RefreshExpiresIn)
	}
}

func TestLoginPassword_ShorterRefreshTokenKept(t *testing.T) {
	h := newLoginHarness(t)
	h.svc.policy = LoginPolicy{SessionTTL: 48 * time.Hour, RefreshTokenTTL: time.Hour}
	if _, err := h.login(loginPassword); err != nil {
		t.Fatal(err)
	}
	if !h.refresh.gotExpires.Equal(h.now.Add(time.Hour)) || !h.sessions.started.ExpiresAt.Equal(h.now.Add(48*time.Hour)) {
		t.Fatalf("refresh %s session %s", h.refresh.gotExpires, h.sessions.started.ExpiresAt)
	}
}

func TestLoginPassword_NoPreviousSession(t *testing.T) {
	h := newLoginHarness(t)
	if _, err := h.login(loginPassword); err != nil {
		t.Fatal(err)
	}
	if len(h.refresh.revokedFor) != 0 {
		t.Fatalf("nothing to revoke, got %v", h.refresh.revokedFor)
	}
}

func TestLoginPassword_ExpiredAdminLockAllowsLogin(t *testing.T) {
	h := newLoginHarness(t)
	past := h.now.Add(-time.Minute)
	h.user.LockedUntil = &past
	if _, err := h.login(loginPassword); err != nil {
		t.Fatalf("an expired lock must not block login: %v", err)
	}
}

func TestLoginPassword_ResetFailureStillSucceeds(t *testing.T) {
	h := newLoginHarness(t)
	h.attempts.resetErr = errors.New("redis down")
	if res, err := h.login(loginPassword); err != nil || res.Tokens == nil {
		t.Fatalf("reset is best effort, got %+v %v", res, err)
	}
}

// ---- PASSWORD: lockout ---------------------------------------------------

func TestLoginPassword_LockedPhoneDoesNoWork(t *testing.T) {
	h := newLoginHarness(t)
	h.attempts.reserveErr = models.NewAppError(models.CodeAccountLocked).WithRetryAfter(10 * time.Minute)
	res, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeAccountLocked)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != 10*time.Minute {
		t.Fatalf("Retry-After lost: %v", appErr.RetryAfter)
	}
	h.wantNoSession(t, res)
	if h.store.commits != 0 || h.users.failedCalls != 0 || h.attempts.released != 0 {
		t.Fatal("a locked phone must not reach the database")
	}
}

func TestLoginPassword_RedisDownOnReserve(t *testing.T) {
	h := newLoginHarness(t)
	h.attempts.reserveErr = models.NewAppError(models.CodeServiceUnavailable)
	res, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeServiceUnavailable)
	h.wantNoSession(t, res)
	if h.store.commits != 0 || h.attempts.released != 0 {
		t.Fatal("nothing reserved, nothing to release")
	}
}

// ---- PASSWORD: wrong credentials (indistinguishable) ---------------------

func TestLoginPassword_InvalidCredentialsAreIndistinguishable(t *testing.T) {
	cases := map[string]func(h *loginHarness) string{
		"wrong password": func(*loginHarness) string { return "Wrong#Pass1" },
		"unknown phone":  func(h *loginHarness) string { h.users.user = nil; return loginPassword },
		"no password set": func(h *loginHarness) string {
			h.user.PasswordHash = ""
			return loginPassword
		},
		"unreadable stored hash": func(h *loginHarness) string {
			h.user.PasswordHash = "not-a-phc-string"
			return loginPassword
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			h := newLoginHarness(t)
			res, err := h.login(setup(h))
			wantAppError(t, err, models.CodeInvalidCredentials)
			h.wantNoSession(t, res)
			if h.attempts.lockChecks != 1 || h.attempts.released != 0 {
				t.Fatalf("wrong credentials keep the attempt and check the lock: %+v", h.attempts)
			}
			if h.users.successCalls != 0 || h.sessions.started != nil {
				t.Fatal("no session work on wrong credentials")
			}
		})
	}
}

func TestLoginPassword_WrongPasswordRecordedForKnownUser(t *testing.T) {
	h := newLoginHarness(t)
	h.attempts.attempt = 3
	_, err := h.login("Wrong#Pass1")
	wantAppError(t, err, models.CodeInvalidCredentials)
	if h.users.failedCalls != 1 {
		t.Fatalf("want failed login recorded once, got %d", h.users.failedCalls)
	}
	if len(h.audit.entries) != 1 {
		t.Fatalf("want 1 audit entry, got %+v", h.audit.entries)
	}
	e := h.audit.entries[0]
	if e.Action != "login.failed" || *e.ResourceID != h.user.ID || e.Payload["failed_attempts"] != 1 ||
		e.Payload["phone_number"] != utils.MaskPhone(loginPhone) || e.Payload["client_device_id"] != testDevice.ClientDeviceID {
		t.Fatalf("audit %+v", e)
	}
	if h.store.commits != 2 {
		t.Fatalf("want read tx + failure bookkeeping tx, got %d commits", h.store.commits)
	}
}

func TestLoginPassword_UnknownPhoneRecordsNothing(t *testing.T) {
	h := newLoginHarness(t)
	h.users.user = nil
	_, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeInvalidCredentials)
	if h.users.failedCalls != 0 || len(h.audit.entries) != 0 {
		t.Fatal("there is no user row to record against")
	}
}

func TestLoginPassword_FailureBookkeepingIsBestEffort(t *testing.T) {
	t.Run("record failed login", func(t *testing.T) {
		h := newLoginHarness(t)
		h.users.failErr = errDB
		_, err := h.login("Wrong#Pass1")
		wantAppError(t, err, models.CodeInvalidCredentials)
		if h.attempts.released != 0 || h.store.rollbacks != 1 {
			t.Fatalf("still 2013, bookkeeping rolled back: %+v rollbacks=%d", h.attempts, h.store.rollbacks)
		}
	})
	t.Run("audit", func(t *testing.T) {
		h := newLoginHarness(t)
		h.audit.err = errDB
		_, err := h.login("Wrong#Pass1")
		wantAppError(t, err, models.CodeInvalidCredentials)
	})
}

func TestLoginPassword_LastAttemptLocks(t *testing.T) {
	h := newLoginHarness(t)
	h.attempts.attempt, h.attempts.max = 5, 5
	res, err := h.login("Wrong#Pass1")
	wantAppError(t, err, models.CodeAccountLocked)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != 15*time.Minute {
		t.Fatalf("want Retry-After 15m, got %v", appErr.RetryAfter)
	}
	h.wantNoSession(t, res)
	if h.attempts.released != 0 {
		t.Fatal("a lock is not an internal failure")
	}
}

func TestLoginPassword_LockFailureReleasesAttempt(t *testing.T) {
	h := newLoginHarness(t)
	h.attempts.lockErr = models.NewAppError(models.CodeServiceUnavailable)
	_, err := h.login("Wrong#Pass1")
	wantAppError(t, err, models.CodeServiceUnavailable)
	if h.attempts.released != 1 {
		t.Fatalf("an internal failure gives the attempt back, released=%d", h.attempts.released)
	}
}

// ---- PASSWORD: account state (only after a correct password) -------------

func TestLoginPassword_AdminLock(t *testing.T) {
	h := newLoginHarness(t)
	until := h.now.Add(90*time.Second + 300*time.Millisecond)
	h.user.LockedUntil = &until
	res, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeAccountLocked)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != 91*time.Second {
		t.Fatalf("want Retry-After rounded up to 91s, got %v", appErr.RetryAfter)
	}
	h.wantNoSession(t, res)

	// Wrong password on an admin-locked account: still the generic answer.
	h2 := newLoginHarness(t)
	h2.user.LockedUntil = &until
	_, err = h2.login("Wrong#Pass1")
	wantAppError(t, err, models.CodeInvalidCredentials)
}

func TestLoginPassword_NotActive(t *testing.T) {
	h := newLoginHarness(t)
	h.user.StatusID = userSuspended
	res, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeAccountNotActive)
	h.wantNoSession(t, res)
	if h.attempts.released != 0 {
		t.Fatal("not active is a client outcome, the attempt stays used")
	}

	h2 := newLoginHarness(t)
	h2.user.StatusID = userSuspended
	_, err = h2.login("Wrong#Pass1")
	wantAppError(t, err, models.CodeInvalidCredentials)
}

func TestLoginPassword_InactiveTenant(t *testing.T) {
	h := newLoginHarness(t)
	h.svc.serviceProviders = fakeTenants{sp: &models.ServiceProvider{ID: h.tenant, StatusID: spSuspended}}
	res, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeServiceProviderNotFound)
	h.wantNoSession(t, res)
	if h.store.rollbacks != 1 {
		t.Fatalf("read tx must roll back, rollbacks=%d", h.store.rollbacks)
	}
}

// ---- PASSWORD: internal failures -----------------------------------------

func TestLoginPassword_InternalFailuresReleaseAttempt(t *testing.T) {
	cases := map[string]func(h *loginHarness){
		"tenant lookup":           func(h *loginHarness) { h.svc.serviceProviders = failingTenants{} },
		"find user":               func(h *loginHarness) { h.users.findErr = errDB },
		"resolve user status":     func(h *loginHarness) { h.svc.userStatuses = fakeStatuses{} },
		"record successful login": func(h *loginHarness) { h.users.successErr = errDB },
		"upsert device":           func(h *loginHarness) { h.devices.err = errDB },
		"revoke device sessions":  func(h *loginHarness) { h.sessions.revokeErr = errDB },
		"revoke refresh tokens":   func(h *loginHarness) { h.refresh.revokeErr = errDB },
		"start session":           func(h *loginHarness) { h.sessions.startErr = errDB },
		"issue refresh token":     func(h *loginHarness) { h.refresh.issueErr = errDB },
		"sign access token":       func(h *loginHarness) { h.signer.err = errDB },
		"audit":                   func(h *loginHarness) { h.audit.err = errDB },
		"read tx begin/commit": func(h *loginHarness) {
			s := &failingCommitStore{failOn: 1}
			h.svc.store = s
		},
		"write tx commit": func(h *loginHarness) {
			s := &failingCommitStore{failOn: 2}
			h.svc.store = s
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			h := newLoginHarness(t)
			setup(h)
			res, err := h.login(loginPassword)
			if err == nil {
				t.Fatal("want an error")
			}
			if isAppError(err) {
				t.Fatalf("internal failures are wrapped errors (500), got %v", err)
			}
			if res != nil || h.attempts.reset != 0 {
				t.Fatalf("no response / reset on failure, got %+v", res)
			}
			if h.attempts.released != 1 {
				t.Fatalf("attempt must be released, released=%d", h.attempts.released)
			}
		})
	}
}

func TestLoginPassword_FailedStepRollsBack(t *testing.T) {
	h := newLoginHarness(t)
	h.audit.err = errDB
	if _, err := h.login(loginPassword); err == nil {
		t.Fatal("want error")
	}
	if h.store.commits != 1 || h.store.rollbacks != 1 {
		t.Fatalf("want read tx committed and write tx rolled back, got commits=%d rollbacks=%d", h.store.commits, h.store.rollbacks)
	}
}

func TestLoginPassword_SignErrorIsWrapped(t *testing.T) {
	h := newLoginHarness(t)
	h.signer.err = errDB
	_, err := h.login(loginPassword)
	if !errors.Is(err, errDB) || !strings.Contains(err.Error(), "login: signing access token") {
		t.Fatalf("want wrapped sign error, got %v", err)
	}
}

func TestLoginPassword_BlockedDevice(t *testing.T) {
	h := newLoginHarness(t)
	h.devices.err = models.NewAppError(models.CodeDeviceNotAllowed)
	res, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeDeviceNotAllowed)
	h.wantNoSession(t, res)
	if h.attempts.released != 0 || h.store.rollbacks != 1 {
		t.Fatalf("a blocked device is a client outcome; released=%d rollbacks=%d", h.attempts.released, h.store.rollbacks)
	}
}

func TestLoginPassword_ReleaseFailureKeepsOriginalError(t *testing.T) {
	h := newLoginHarness(t)
	h.users.findErr = errDB
	h.attempts.releaseErr = errors.New("redis down")
	_, err := h.login(loginPassword)
	if !errors.Is(err, errDB) {
		t.Fatalf("want the original error, got %v", err)
	}
}

// ---- helpers -------------------------------------------------------------

func TestIsInternalFailure(t *testing.T) {
	cases := map[string]struct {
		err  error
		want bool
	}{
		"plain error":   {errDB, true},
		"wrapped error": {errors.Join(errDB), true},
		"internal":      {models.NewAppError(models.CodeInternal), true},
		"unavailable":   {models.NewAppError(models.CodeServiceUnavailable), true},
		"unauthorized":  {models.NewAppError(models.CodeInvalidCredentials), false},
		"forbidden":     {models.NewAppError(models.CodeAccountLocked), false},
		"not found":     {models.NewAppError(models.CodeServiceProviderNotFound), false},
	}
	for name, tc := range cases {
		if got := isInternalFailure(tc.err); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

func TestSecondsUntil(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		t    time.Time
		want int64
	}{
		{now.Add(900 * time.Second), 900},
		{now.Add(1499 * time.Millisecond), 1},
		{now.Add(1500 * time.Millisecond), 2},
		{now, 0},
		{now.Add(-time.Minute), 0},
	}
	for _, tc := range cases {
		if got := secondsUntil(tc.t, now); got != tc.want {
			t.Errorf("secondsUntil(%s) = %d, want %d", tc.t.Sub(now), got, tc.want)
		}
	}
}

func TestLoginDevice_OptionalFieldsAndUserAgent(t *testing.T) {
	d := loginDevice(models.DeviceHeaders{ClientDeviceID: "d", DeviceType: "WEB", DeviceName: "Pixel", AppVersion: "2.0"},
		LoginInput{IPAddress: "not-an-ip", UserAgent: "  " + strings.Repeat("a", 600) + "  "})
	if d.DeviceName == nil || *d.DeviceName != "Pixel" || d.AppVersion == nil || *d.AppVersion != "2.0" ||
		d.OSName != nil || d.OSVersion != nil {
		t.Fatalf("optional fields %+v", d)
	}
	if d.IPAddress != nil {
		t.Fatalf("an invalid IP must be dropped, got %q", *d.IPAddress)
	}
	if d.UserAgent == nil || len(*d.UserAgent) != 512 {
		t.Fatalf("user agent must be trimmed and capped at 512")
	}

	empty := loginDevice(models.DeviceHeaders{ClientDeviceID: "d", DeviceType: "WEB"}, LoginInput{})
	if empty.UserAgent != nil || empty.IPAddress != nil {
		t.Fatalf("empty network details must be nil, got %+v", empty)
	}
}

// ---- password check slots ------------------------------------------------

func TestLoginPassword_OverloadedHashSlotsFailFastWith503(t *testing.T) {
	h := newLoginHarness(t)
	h.svc.hashSlots = make(chan struct{}, 1)
	h.svc.hashSlots <- struct{}{} // the only slot is busy
	h.svc.hashWait = 20 * time.Millisecond

	res, err := h.login(loginPassword)
	wantAppError(t, err, models.CodeServiceUnavailable)
	if appErr, _ := models.AsAppError(err); appErr.RetryAfter != time.Second {
		t.Fatalf("want Retry-After 1s, got %v", appErr.RetryAfter)
	}
	h.wantNoSession(t, res)
	if h.attempts.released != 1 || h.users.failedCalls != 0 {
		t.Fatalf("overload is not a wrong password: released=%d failed=%d", h.attempts.released, h.users.failedCalls)
	}
}

func TestLoginPassword_CancelledWhileWaitingForSlot(t *testing.T) {
	h := newLoginHarness(t)
	h.svc.hashSlots = make(chan struct{}, 1)
	h.svc.hashSlots <- struct{}{}
	h.svc.hashWait = time.Minute

	base, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := c.NewContext(base).WithServiceProviderID(h.tenant).WithDeviceMetaData(testDevice)
	_, err := h.svc.Login(ctx, passwordInput(loginPassword))
	if !errors.Is(err, context.Canceled) || isAppError(err) {
		t.Fatalf("want wrapped context.Canceled, got %v", err)
	}
	if h.attempts.released != 1 {
		t.Fatal("a cancelled request gives its attempt back")
	}
}

func TestLoginPassword_SlotsBoundConcurrentChecks(t *testing.T) {
	h := newLoginHarness(t)
	const slots, n = 2, 12
	h.svc.hashSlots = make(chan struct{}, slots)
	h.svc.hashWait = time.Minute

	var wg sync.WaitGroup
	var peak, cur, ok int32
	var mu sync.Mutex
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := h.svc.acquireHashSlot(h.ctx()); err != nil {
				errs <- err
				return
			}
			mu.Lock()
			cur++
			peak = max(peak, cur)
			mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			mu.Lock()
			cur--
			ok++
			mu.Unlock()
			h.svc.releaseHashSlot()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if peak > slots || ok != n {
		t.Fatalf("peak concurrent checks %d (max %d), completed %d/%d", peak, slots, ok, n)
	}
	if len(h.svc.hashSlots) != 0 {
		t.Fatal("every slot must be released")
	}
}

func TestPasswordCheckSlots(t *testing.T) {
	if n := passwordCheckSlots(); n < 2 {
		t.Fatalf("want at least 2 slots, got %d", n)
	}
	s := NewLoginService(&fakeStore{}, nil, nil, nil, nil, nil, nil, nil, nil, nil, LoginPolicy{})
	if cap(s.hashSlots) != passwordCheckSlots() || s.hashWait != 5*time.Second {
		t.Fatalf("slots %d wait %s", cap(s.hashSlots), s.hashWait)
	}
}
