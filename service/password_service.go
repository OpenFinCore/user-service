package service

import (
	"fmt"
	"time"

	"github.com/google/uuid"

	"ofc-user-service/conf"
	c "ofc-user-service/context"
	"ofc-user-service/logger"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	utils "ofc-user-service/utils"
)

// The capabilities PasswordService uses; the concrete services satisfy
// them, tests substitute fakes.
type (
	passwordTokens interface {
		Issue(ctx c.Context, spID, userID uuid.UUID, requestedIP string, ttl time.Duration) (*IssuedPasswordToken, error)
		Consume(ctx c.Context, token string) (*uuid.UUID, error)
	}
	passwordUsers interface {
		FindByPhone(ctx c.Context, spID uuid.UUID, phone string) (*models.User, error)
		SetPassword(ctx c.Context, userID uuid.UUID, passwordHash, algo string) (bool, error)
	}
	passwordLimits interface {
		Reserve(ctx c.Context, purpose string, spID uuid.UUID, recipient string) error
		RevokeQuietly(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID)
	}
)

// PasswordService is the password domain: asking for a set-password link
// (forgotten password, expired or lost link) and setting the password with
// it. The link is the single-use token of PasswordResetTokenService.
type PasswordService struct {
	store            repository.Store
	serviceProviders registrationTenants
	users            passwordUsers
	userStatuses     statusResolver
	tokens           passwordTokens
	limits           passwordLimits
	audit            Audit
	sms              SMSSender
	config           *conf.Config
}

func NewPasswordService(
	store repository.Store,
	serviceProviders *ServiceProviderService,
	users *UserService,
	userStatuses *UserStatusService,
	tokens *PasswordResetTokenService,
	otps *OTPService,
	audit *AuditLogService,
	sms SMSSender,
	config *conf.Config,
) *PasswordService {
	return &PasswordService{
		store:            store,
		serviceProviders: serviceProviders,
		users:            users,
		userStatuses:     userStatuses,
		tokens:           tokens,
		limits:           otps,
		audit:            audit,
		sms:              sms,
		config:           config,
	}
}

type ForgetPasswordInput struct {
	PhoneNumber string
	// IPAddress and UserAgent describe the caller, for the audit trail.
	IPAddress string
	UserAgent string
}

type ForgetPasswordResult struct {
	Token *string
}

func (s *PasswordService) ForgetPassword(ctx c.Context, in ForgetPasswordInput) (*ForgetPasswordResult, error) {
	spIDPtr := ctx.ServiceProviderID()
	if spIDPtr == nil {
		return nil, models.NewAppError(models.CodeServiceProviderHeaderRequired)
	}
	spID := *spIDPtr
	phone := utils.MaskPhone(in.PhoneNumber)

	if err := s.limits.Reserve(ctx, OTPPurposePasswordLink, spID, in.PhoneNumber); err != nil {
		return nil, err
	}
	release := func() { s.limits.RevokeQuietly(ctx, OTPPurposePasswordLink, spID, in.PhoneNumber, uuid.Nil) }

	var (
		user  *models.User
		token *IssuedPasswordToken
	)
	err := repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
		sp, err := s.serviceProviders.GetActiveByID(ctx, spID)
		if err != nil {
			return fmt.Errorf("password: loading service provider: %w", err)
		}
		if sp == nil {
			return models.NewAppError(models.CodeServiceProviderNotFound)
		}

		u, err := s.users.FindByPhone(ctx, spID, in.PhoneNumber)
		if err != nil {
			return err
		}
		if u == nil {
			return nil
		}
		activeID, err := s.userStatuses.IDByName(ctx, models.UserStatusActive)
		if err != nil {
			return fmt.Errorf("password: resolving user status: %w", err)
		}
		if u.StatusID != activeID {
			return nil // locked, suspended, deactivated: no link
		}
		user = u

		token, err = s.tokens.Issue(ctx, spID, user.ID, in.IPAddress, time.Duration(s.config.PasswordSetup.TokenTTLSeconds)*time.Second)
		if err != nil {
			return fmt.Errorf("password: issuing token: %w", err)
		}
		if err := s.audit.RecordEvent(ctx.WithActorID(user.ID), AuditEvent{
			Action:       "password.link_requested",
			ResourceType: "user",
			ResourceID:   &user.ID,
			Payload:      map[string]any{"phone_number": phone},
			IPAddress:    in.IPAddress,
			UserAgent:    in.UserAgent,
		}); err != nil {
			return fmt.Errorf("password: recording audit: %w", err)
		}
		return nil
	})
	if err != nil {
		if _, isAppErr := models.AsAppError(err); !isAppErr {
			release()
		}
		return nil, err
	}

	result := &ForgetPasswordResult{}
	if user == nil {
		logger.LogInfo(fmt.Sprintf("forget password for %s: no active user, nothing sent", phone), ctx.Session())
		return result, nil
	}

	if s.config.IsDevelopment() {
		result.Token = &token.Token
		logger.LogInfo(fmt.Sprintf("forget password for user %s (development: not sent, token returned in response)", user.ID), ctx.Session())
		return result, nil
	}

	if err := s.sms.Send(ctx, in.PhoneNumber, utils.ResetPasswordSMSText(token.Token, s.config.PasswordSetup.LinkURL, time.Until(token.ExpiresAt))); err != nil {
		logger.LogError(ctx.Session(), fmt.Errorf("password: sending link to %s for user %s: %w", phone, user.ID, err))
		release()
		return result, nil
	}
	logger.LogInfo(fmt.Sprintf("forget password: link sent to %s for user %s", phone, user.ID), ctx.Session())
	return result, nil
}

type SetPasswordInput struct {
	Token    string
	Password string
	// IPAddress and UserAgent describe the caller, for the audit trail.
	IPAddress string
	UserAgent string
}

// SetPassword sets the password of the user the token was issued to. In
// one transaction it consumes the token (unknown, expired, used or
// superseded -> CodeInvalidPasswordToken, all answered alike), stores the
// argon2id hash and records an audit entry. The token is only used up if
// everything commits.
func (s *PasswordService) SetPassword(ctx c.Context, in SetPasswordInput) error {
	spIDPtr := ctx.ServiceProviderID()
	if spIDPtr == nil {
		return models.NewAppError(models.CodeServiceProviderHeaderRequired)
	}

	// Hashing is deliberately slow: keep it outside the transaction.
	hash, err := utils.HashPassword(in.Password)
	if err != nil {
		return fmt.Errorf("password: hashing: %w", err)
	}

	var userID uuid.UUID
	err = repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
		id, err := s.tokens.Consume(ctx, in.Token)
		if err != nil {
			return err
		}
		if id == nil {
			return models.NewAppError(models.CodeInvalidPasswordToken)
		}
		userID = *id

		updated, err := s.users.SetPassword(ctx, userID, hash, utils.PasswordAlgoArgon2id)
		if err != nil {
			return err
		}
		if !updated {
			// The user was deleted after the link was issued.
			return models.NewAppError(models.CodeInvalidPasswordToken)
		}

		if err := s.audit.RecordEvent(ctx.WithActorID(userID), AuditEvent{
			Action:       "password.set",
			ResourceType: "user",
			ResourceID:   &userID,
			IPAddress:    in.IPAddress,
			UserAgent:    in.UserAgent,
		}); err != nil {
			return fmt.Errorf("password: recording audit: %w", err)
		}
		return nil
	})
	if err != nil {
		if appErr, ok := models.AsAppError(err); ok {
			logger.LogInfo(fmt.Sprintf("set password rejected: code %d", appErr.Code), ctx.Session())
		}
		return err
	}

	logger.LogInfo(fmt.Sprintf("password set for user %s", userID), ctx.Session())
	return nil
}
