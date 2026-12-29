package service

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/logger"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	utils "ofc-user-service/utils"
)

// The capabilities LoginService uses from the services it is linked to.
// The concrete services satisfy them; tests substitute fakes.
type (
	loginUsers interface {
		FindByPhone(ctx c.Context, spID uuid.UUID, phone string) (*models.User, error)
		RecordFailedLogin(ctx c.Context, userID uuid.UUID) (int, error)
		RecordSuccessfulLogin(ctx c.Context, userID uuid.UUID, ip string) error
	}
	loginDevices interface {
		UpsertForUser(ctx c.Context, spID, userID uuid.UUID, info models.Device) (*models.Device, error)
	}
	loginSessions interface {
		Start(ctx c.Context, in StartSessionInput) (*models.UserSession, error)
		RevokeActiveForDevice(ctx c.Context, userID, deviceID uuid.UUID) ([]uuid.UUID, error)
	}
	loginRefreshTokens interface {
		Issue(ctx c.Context, spID, sessionID uuid.UUID, expiresAt time.Time) (*IssuedRefreshToken, error)
		RevokeForSessions(ctx c.Context, sessionIDs []uuid.UUID) error
	}
	loginAttempts interface {
		Reserve(ctx c.Context, spID uuid.UUID, phone string) (int, error)
		LockIfExhausted(ctx c.Context, spID uuid.UUID, phone string, attempt int) error
		Release(ctx c.Context, spID uuid.UUID, phone string) error
		Reset(ctx c.Context, spID uuid.UUID, phone string) error
	}
	accessTokenSigner interface {
		SignAccess(sub AccessTokenSubject) (string, time.Time, error)
	}
)

// loginMethod runs one login method (one password_type) for a request
// whose tenant and device are already known. A method either
// authenticates (Status AUTHENTICATED with tokens) or asks for a challenge
// to be answered on its own verify endpoint (Status CHALLENGE_REQUIRED).
type loginMethod func(ctx c.Context, spID uuid.UUID, device models.DeviceHeaders, in LoginInput) (*models.LoginResponse, error)

// LoginPolicy holds the session lifetimes (config "auth"). The failed-login
// limit lives in LoginAttemptService.
type LoginPolicy struct {
	SessionTTL      time.Duration
	RefreshTokenTTL time.Duration
}

// LoginService is the end-user login domain: it checks the password and
// opens a session with an access token (JWT) and a refresh token. It owns
// no table; every step is a method on the service that owns it.
type LoginService struct {
	store            repository.Store
	serviceProviders registrationTenants
	users            loginUsers
	userStatuses     statusResolver
	devices          loginDevices
	sessions         loginSessions
	refreshTokens    loginRefreshTokens
	tokens           accessTokenSigner
	attempts         loginAttempts
	audit            Audit
	policy           LoginPolicy
	// methods maps each implemented password_type to its login method.
	methods map[string]loginMethod
	// dummyHash is checked when the phone is unknown or has no password yet,
	// so those answers take as long as a wrong password.
	dummyHash string
	// hashSlots bounds concurrent password checks: each argon2id check
	// holds 19 MiB, so without a bound memory grows with the number of
	// concurrent logins. Throughput is CPU-bound anyway. A request that
	// can't get a slot within hashWait answers CodeServiceUnavailable.
	hashSlots chan struct{}
	hashWait  time.Duration
	now       func() time.Time
}

// passwordCheckSlots is how many password checks run at once: one per CPU
// (an argon2id check with p=1 keeps one core busy, so more slots add
// memory, ~19 MiB each, but no throughput).
func passwordCheckSlots() int {
	return max(2, runtime.GOMAXPROCS(0))
}

func NewLoginService(
	store repository.Store,
	serviceProviders *ServiceProviderService,
	users *UserService,
	userStatuses *UserStatusService,
	devices *DeviceService,
	sessions *UserSessionService,
	refreshTokens *RefreshTokenService,
	tokens *TokenSigner,
	attempts *LoginAttemptService,
	auditLogs *AuditLogService,
	policy LoginPolicy,
) *LoginService {
	s := &LoginService{
		store:            store,
		serviceProviders: serviceProviders,
		users:            users,
		userStatuses:     userStatuses,
		devices:          devices,
		sessions:         sessions,
		refreshTokens:    refreshTokens,
		tokens:           tokens,
		attempts:         attempts,
		audit:            auditLogs,
		policy:           policy,
		dummyHash:        newDummyPasswordHash(),
		hashSlots:        make(chan struct{}, passwordCheckSlots()),
		hashWait:         5 * time.Second,
		now:              time.Now,
	}
	s.methods = map[string]loginMethod{
		models.PasswordTypePassword: s.loginWithPassword,
	}
	return s
}

func newDummyPasswordHash() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	hash, err := utils.HashPassword(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		panic(fmt.Errorf("login: creating dummy password hash: %w", err))
	}
	return hash
}

// LoginInput is a validated login request plus the caller's network details.
type LoginInput struct {
	PhoneNumber  string
	Password     string
	PasswordType string
	IPAddress    string
	UserAgent    string
}

func (s *LoginService) Login(ctx c.Context, in LoginInput) (*models.LoginResponse, error) {
	spIDPtr := ctx.ServiceProviderID()
	if spIDPtr == nil {
		return nil, models.NewAppError(models.CodeServiceProviderHeaderRequired)
	}
	deviceInfo := ctx.DeviceMetaData()
	if deviceInfo == nil {
		return nil, models.NewAppError(models.CodeDeviceIDHeaderRequired)
	}
	method, ok := s.methods[in.PasswordType]
	if !ok {
		if slices.Contains(models.PasswordType, in.PasswordType) {
			return nil, models.NewAppError(models.CodeLoginMethodNotAvailable)
		}
		return nil, models.NewAppError(models.CodeInvalidPasswordType)
	}
	return method(ctx, *spIDPtr, *deviceInfo, in)
}

func (s *LoginService) loginWithPassword(ctx c.Context, spID uuid.UUID, device models.DeviceHeaders, in LoginInput) (*models.LoginResponse, error) {
	phone := utils.MaskPhone(in.PhoneNumber)

	attempt, err := s.attempts.Reserve(ctx, spID, in.PhoneNumber)
	if err != nil {
		logLoginRejected(ctx, phone, err)
		return nil, err
	}

	res, err := s.login(ctx, spID, device, in, phone, attempt)
	if err != nil {
		if isInternalFailure(err) {
			if relErr := s.attempts.Release(ctx, spID, in.PhoneNumber); relErr != nil {
				logger.LogError(ctx.Session(), relErr)
			}
		}
		return nil, err
	}
	if err := s.attempts.Reset(ctx, spID, in.PhoneNumber); err != nil {
		logger.LogError(ctx.Session(), err) // the count expires with its window anyway
	}
	logger.LogInfo(fmt.Sprintf("login succeeded for %s", phone), ctx.Session())
	return res, nil
}

func (s *LoginService) login(ctx c.Context, spID uuid.UUID, deviceInfo models.DeviceHeaders, in LoginInput, phone string, attempt int) (*models.LoginResponse, error) {
	// 2. Tenant and user (read only).
	var user *models.User
	err := repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
		sp, err := s.serviceProviders.GetActiveByID(ctx, spID)
		if err != nil {
			return fmt.Errorf("login: loading tenant: %w", err)
		}
		if sp == nil {
			return models.NewAppError(models.CodeServiceProviderNotFound)
		}
		user, err = s.users.FindByPhone(ctx, spID, in.PhoneNumber)
		if err != nil {
			return fmt.Errorf("login: finding user: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	matches, err := s.passwordMatches(ctx, user, in.Password)
	if err != nil {
		return nil, err
	}
	if !matches {
		return nil, s.rejectWrongPassword(ctx, spID, user, phone, deviceInfo.ClientDeviceID, in, attempt)
	}

	now := s.now()
	if user.LockedUntil != nil && user.LockedUntil.After(now) {
		logger.LogInfo(fmt.Sprintf("login rejected for %s: account locked until %s", phone, user.LockedUntil.UTC().Format(time.RFC3339)), ctx.Session())
		return nil, models.NewAppError(models.CodeAccountLocked).WithRetryAfter(roundUpToSecond(user.LockedUntil.Sub(now)))
	}
	activeID, err := s.userStatuses.IDByName(ctx, models.UserStatusActive)
	if err != nil {
		return nil, fmt.Errorf("login: resolving user status: %w", err)
	}
	if user.StatusID != activeID {
		logger.LogInfo(fmt.Sprintf("login rejected for %s: account not active", phone), ctx.Session())
		return nil, models.NewAppError(models.CodeAccountNotActive)
	}

	var res *models.LoginResponse
	err = repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
		if err := s.users.RecordSuccessfulLogin(ctx, user.ID, in.IPAddress); err != nil {
			return err
		}
		device, err := s.devices.UpsertForUser(ctx, spID, user.ID, loginDevice(deviceInfo, in))
		if err != nil {
			return err
		}
		revoked, err := s.sessions.RevokeActiveForDevice(ctx, user.ID, device.ID)
		if err != nil {
			return err
		}
		if err := s.refreshTokens.RevokeForSessions(ctx, revoked); err != nil {
			return err
		}
		session, err := s.sessions.Start(ctx, StartSessionInput{
			TenantID:  spID,
			UserID:    user.ID,
			DeviceID:  device.ID,
			IPAddress: in.IPAddress,
			UserAgent: in.UserAgent,
			ExpiresAt: now.Add(s.policy.SessionTTL).UTC(),
		})
		if err != nil {
			return err
		}
		refreshExpiresAt := now.Add(s.policy.RefreshTokenTTL).UTC()
		if refreshExpiresAt.After(session.ExpiresAt) {
			refreshExpiresAt = session.ExpiresAt
		}
		refresh, err := s.refreshTokens.Issue(ctx, spID, session.ID, refreshExpiresAt)
		if err != nil {
			return err
		}
		access, accessExpiresAt, err := s.tokens.SignAccess(AccessTokenSubject{
			UserID: user.ID, TenantID: spID, SessionID: session.ID, RoleID: user.RoleID,
		})
		if err != nil {
			return fmt.Errorf("login: signing access token: %w", err)
		}
		if err := s.audit.RecordEvent(ctx.WithActorID(user.ID), AuditEvent{
			Action:       "login.succeeded",
			ResourceType: "user",
			ResourceID:   &user.ID,
			Payload:      map[string]any{"phone_number": phone, "client_device_id": deviceInfo.ClientDeviceID},
			IPAddress:    in.IPAddress,
			UserAgent:    in.UserAgent,
		}); err != nil {
			return fmt.Errorf("login: recording audit: %w", err)
		}
		res = &models.LoginResponse{
			Tokens: &models.LoginTokens{
				AccessToken:      access,
				TokenType:        "Bearer",
				ExpiresIn:        secondsUntil(accessExpiresAt, now),
				RefreshToken:     refresh.Token,
				RefreshExpiresIn: secondsUntil(refresh.ExpiresAt, now),
			},
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// acquireHashSlot waits for a password-check slot; release it with
// releaseHashSlot. Overload (no slot within hashWait) fails with
// CodeServiceUnavailable; a cancelled request with a wrapped error.
func (s *LoginService) acquireHashSlot(ctx c.Context) error {
	timer := time.NewTimer(s.hashWait)
	defer timer.Stop()
	select {
	case s.hashSlots <- struct{}{}:
		return nil
	case <-timer.C:
		return models.NewAppError(models.CodeServiceUnavailable).WithRetryAfter(time.Second).
			WithCause(fmt.Errorf("login: no password check slot within %s", s.hashWait))
	case <-stdContext(ctx).Done():
		return fmt.Errorf("login: waiting for password check slot: %w", stdContext(ctx).Err())
	}
}

func (s *LoginService) releaseHashSlot() { <-s.hashSlots }

func (s *LoginService) passwordMatches(ctx c.Context, user *models.User, password string) (bool, error) {
	if err := s.acquireHashSlot(ctx); err != nil {
		return false, err
	}
	defer s.releaseHashSlot()

	hash, real := s.dummyHash, false
	if user != nil && user.PasswordHash != "" {
		hash, real = user.PasswordHash, true
	}
	ok, err := utils.VerifyPassword(password, hash)
	if err != nil {
		if real {
			logger.LogError(ctx.Session(), fmt.Errorf("login: stored password hash for user %s is unreadable: %w", user.ID, err))
		}
		return false, nil
	}
	return ok && real, nil
}

func (s *LoginService) rejectWrongPassword(ctx c.Context, spID uuid.UUID, user *models.User, phone, clientDeviceID string, in LoginInput, attempt int) error {
	if user != nil {
		err := repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
			count, err := s.users.RecordFailedLogin(ctx, user.ID)
			if err != nil {
				return err
			}
			return s.audit.RecordEvent(ctx.WithActorID(user.ID), AuditEvent{
				Action:       "login.failed",
				ResourceType: "user",
				ResourceID:   &user.ID,
				Payload:      map[string]any{"phone_number": phone, "client_device_id": clientDeviceID, "failed_attempts": count},
				IPAddress:    in.IPAddress,
				UserAgent:    in.UserAgent,
			})
		})
		if err != nil {
			logger.LogError(ctx.Session(), fmt.Errorf("login: recording failed login for user %s: %w", user.ID, err))
		}
	}
	if err := s.attempts.LockIfExhausted(ctx, spID, in.PhoneNumber, attempt); err != nil {
		logLoginRejected(ctx, phone, err)
		return err
	}
	logger.LogInfo(fmt.Sprintf("login rejected for %s: invalid credentials (attempt %d)", phone, attempt), ctx.Session())
	return models.NewAppError(models.CodeInvalidCredentials)
}

func isInternalFailure(err error) bool {
	var appErr *models.AppError
	if !errors.As(err, &appErr) {
		return true
	}
	return appErr.Kind == models.KindInternal || appErr.Kind == models.KindUnavailable
}

func logLoginRejected(ctx c.Context, phone string, err error) {
	var appErr *models.AppError
	if errors.As(err, &appErr) && appErr.Code == models.CodeAccountLocked.Code {
		logger.LogInfo(fmt.Sprintf("login rejected for %s: too many failed attempts", phone), ctx.Session())
	}
}

// secondsUntil is the whole seconds from now to t (never negative).
func secondsUntil(t, now time.Time) int64 {
	d := t.Sub(now).Round(time.Second)
	if d < 0 {
		return 0
	}
	return int64(d / time.Second)
}

func loginDevice(d models.DeviceHeaders, in LoginInput) models.Device {
	return models.Device{
		ClientDeviceID: d.ClientDeviceID,
		DeviceType:     d.DeviceType,
		DeviceName:     utils.OptionalString(d.DeviceName),
		OSName:         utils.OptionalString(d.OSName),
		OSVersion:      utils.OptionalString(d.OSVersion),
		AppVersion:     utils.OptionalString(d.AppVersion),
		IPAddress:      utils.IPString(in.IPAddress),
		UserAgent:      utils.OptionalString(utils.Truncate(strings.TrimSpace(in.UserAgent), 512)),
	}
}
