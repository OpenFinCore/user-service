package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"ofc-user-service/conf"
	"ofc-user-service/logger"
	"ofc-user-service/repository"
	pgstore "ofc-user-service/repository/postgres"

	"go.uber.org/zap"
)

// Container wires the store to every entity-specific service and runs the
// lookup-table seeders once at startup. It has no HTTP/API surface -
// consumers (future controllers, jobs, tests) reach into it directly.
type Container struct {
	Store  repository.Store
	Redis  *redis.Client
	Log    *zap.Logger
	Config *conf.Config

	ServiceProviderStatuses    *ServiceProviderStatusService
	UserTypeStatuses           *UserTypeStatusService
	TwoFactorStatuses          *TwoFactorStatusService
	UserStatuses               *UserStatusService
	DeviceStatuses             *DeviceStatusService
	SessionStatuses            *SessionStatusService
	RefreshTokenStatuses       *RefreshTokenStatusService
	PasswordResetTokenStatuses *PasswordResetTokenStatusService

	ServiceProviders *ServiceProviderService
	UserTypes        *UserTypeService
	Permissions      *PermissionService
	Roles            *RoleService
	RolePermissions  *RolePermissionService
	Countries        *CountryService
	Users            *UserService

	Devices             *DeviceService
	UserSessions        *UserSessionService
	RefreshTokens       *RefreshTokenService
	PasswordResetTokens *PasswordResetTokenService
	AuditLogs           *AuditLogService

	// Domain services: they own no table, they combine the ones above.
	Auth         *AuthService
	OTPs         *OTPService
	Registration *RegistrationService
	Passwords    *PasswordService
	Login        *LoginService
	Tokens       *TokenSigner

	Seeds SeedsService
}

func NewServiceContainer() *Container {
	config := conf.GetConfig()
	log := logger.LoggerInit(config.Logger)
	store := pgstore.SharedStore()

	serviceProviderStatuses := NewServiceProviderStatusService(store)
	deviceStatuses := NewDeviceStatusService(store)
	userTypeStatuses := NewUserTypeStatusService(store)
	passwordTokenStatuses := NewPasswordResetTokenStatusService(store)
	sessionStatuses := NewSessionStatusService(store)
	refreshTokenStatuses := NewRefreshTokenStatusService(store)

	container := &Container{
		Store:  store,
		Log:    log,
		Config: config,

		ServiceProviderStatuses:    serviceProviderStatuses,
		UserTypeStatuses:           userTypeStatuses,
		TwoFactorStatuses:          NewTwoFactorStatusService(store),
		UserStatuses:               NewUserStatusService(store),
		DeviceStatuses:             deviceStatuses,
		SessionStatuses:            sessionStatuses,
		RefreshTokenStatuses:       refreshTokenStatuses,
		PasswordResetTokenStatuses: passwordTokenStatuses,

		ServiceProviders: NewServiceProviderService(store, serviceProviderStatuses),
		UserTypes:        NewUserTypeService(store, userTypeStatuses),
		Permissions:      NewPermissionService(store),
		Roles:            NewRoleService(store),
		RolePermissions:  NewRolePermissionService(store),
		Countries:        NewCountryService(store),
		Users:            NewUserService(store),

		Devices:             NewDeviceService(store, deviceStatuses),
		UserSessions:        NewUserSessionService(store, sessionStatuses),
		RefreshTokens:       NewRefreshTokenService(store, refreshTokenStatuses),
		PasswordResetTokens: NewPasswordResetTokenService(store, passwordTokenStatuses),
		AuditLogs:           NewAuditLogService(store),
	}

	container.Seeds = NewSeedsService(store, config)
	if err := container.Seeds.SeedAll(); err != nil {
		panic(fmt.Errorf("seeding failed: %w", err))
	}

	if config.IsDevelopment() {
		devTenantID, err := uuid.Parse(config.DevTenant.ID)
		if err != nil {
			panic(fmt.Errorf("devTenant.id must be a UUID: %w", err))
		}
		ensureDevTenant(NewDevTenantService(store, container.ServiceProviders, devTenantID, config.DevTenant.Name))
		ensureDevTenantDefaults(store, container.Roles, container.UserTypes, devTenantID)
	}

	container.Redis = repository.SharedRedis()
	rateLimits := map[string]RateLimit{}
	for name, rl := range config.RateLimits {
		rateLimits[name] = RateLimit{Limit: rl.Limit, Window: time.Duration(rl.WindowSeconds) * time.Second}
	}
	container.Auth = NewAuthService(container.Redis, time.Duration(config.Request.ReplayWindowSeconds)*time.Second).
		WithTrustedProxies(config.HTTP.TrustedProxyPrefixes()).
		WithRateLimits(rateLimits)
	container.OTPs = NewOTPService(repository.SharedRedis(), config.OTP.HashSecret, OTPPolicy{
		Length:             config.OTP.Length,
		TTL:                time.Duration(config.OTP.TTLSeconds) * time.Second,
		ResendCooldown:     time.Duration(config.OTP.ResendCooldownSeconds) * time.Second,
		MaxRequestsPerHour: config.OTP.MaxRequestsPerHour,
		MaxVerifyAttempts:  config.OTP.MaxVerifyAttempts,
		VerifiedTokenTTL:   time.Duration(config.OTP.VerifiedRegisterationTokenTtlSeconds) * time.Second,
	})
	container.Registration = NewRegistrationService(
		store,
		container.ServiceProviders,
		container.Users,
		container.Devices,
		container.Roles,
		container.UserTypes,
		container.Countries,
		container.UserStatuses,
		container.TwoFactorStatuses,
		container.PasswordResetTokens,
		PasswordSetupPolicy{
			TokenTTL: time.Duration(config.PasswordSetup.TokenTTLSeconds) * time.Second,
			LinkURL:  config.PasswordSetup.LinkURL,
		},
		container.OTPs,
		container.AuditLogs,
		UnconfiguredSMSSender{},
		config,
	)

	container.Passwords = NewPasswordService(
		store,
		container.ServiceProviders,
		container.Users,
		container.UserStatuses,
		container.PasswordResetTokens,
		container.OTPs,
		container.AuditLogs,
		UnconfiguredSMSSender{},
		config,
	)

	tokens, err := NewTokenSigner(config.Auth)
	if err != nil {
		panic(err)
	}
	container.Tokens = tokens
	container.Login = NewLoginService(
		store,
		container.ServiceProviders,
		container.Users,
		container.UserStatuses,
		container.Devices,
		container.UserSessions,
		container.RefreshTokens,
		tokens,
		NewLoginAttemptService(container.Redis, config.Auth.MaxFailedLogins, time.Duration(config.Auth.LockoutSeconds)*time.Second),
		container.AuditLogs,
		LoginPolicy{
			SessionTTL:      time.Duration(config.Auth.SessionTTLSeconds) * time.Second,
			RefreshTokenTTL: time.Duration(config.Auth.RefreshTokenTTLSeconds) * time.Second,
		},
	)

	if config.IsDevelopment() {
		if config.Auth.SigningPrivateKey == "" {
			logger.LogWarning("", "auth.signingPrivateKey is empty: using a throwaway signing key, access tokens stop verifying after a restart.")
		}
		logger.LogWarning("", "stage is DEVELOPMENT: OTPs are returned in API responses and the dev tenant is enabled. Never run this stage in production.")
	}
	return container
}

// Ready reports whether the service's dependencies answer (readiness
// probe).
func (c *Container) Ready(ctx context.Context) error {
	if err := c.Store.Ping(ctx); err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	if err := c.Redis.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("redis: %w", err)
	}
	return nil
}

// Close releases the database pool and the Redis client (graceful
// shutdown, after the HTTP server has drained).
func (c *Container) Close() error {
	return errors.Join(c.Store.Close(), c.Redis.Close())
}
