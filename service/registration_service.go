package service

import (
	"fmt"
	"strings"
	"time"

	"ofc-user-service/conf"
	c "ofc-user-service/context"
	"ofc-user-service/logger"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	utils "ofc-user-service/utils"

	"github.com/google/uuid"
	"github.com/nyaruka/phonenumbers"
)

type RequestOTPInput struct {
	PhoneNumber string
	// IPAddress and UserAgent describe the caller, for the audit trail.
	IPAddress string
	UserAgent string
}

type RequestOTPResult struct {
	DeviceRecordID uuid.UUID
	ExpiresAt      time.Time
	ResendAfter    time.Duration
	// Code is the plain OTP. It is set ONLY in the development stage, where
	// no SMS is sent; it is always nil otherwise.
	Code *string
}

type ConfirmOtpInput struct {
	PhoneNumber string
	OTP         string
	// IPAddress and UserAgent describe the caller, for the audit trail.
	IPAddress string
	UserAgent string
}

// The capabilities RegistrationService uses from the services it is linked
// to. The concrete services satisfy them; tests substitute fakes.
type (
	registrationTenants interface {
		GetActiveByID(ctx c.Context, id uuid.UUID) (*models.ServiceProvider, error)
	}
	registrationUsers interface {
		PhoneExists(ctx c.Context, spID uuid.UUID, phone string) (bool, error)
		CreateUser(ctx c.Context, user *models.User) error
	}
	registrationDevices interface {
		GetPending(ctx c.Context, spID uuid.UUID, clientDeviceID string) (*models.Device, error)
		RegisterPending(ctx c.Context, spID uuid.UUID, info models.Device) (*models.Device, error)
		ActivateForUser(ctx c.Context, deviceID, userID uuid.UUID) (bool, error)
	}
	registrationRoles interface {
		GetActiveTenantRole(ctx c.Context, spID uuid.UUID, name string) (*models.Role, error)
	}
	registrationUserTypes interface {
		GetActiveTenantType(ctx c.Context, spID uuid.UUID, name string) (*models.UserType, error)
	}
	registrationCountries interface {
		GetActiveByAlpha2(ctx c.Context, code string) (*models.Country, error)
	}
	registrationPasswordTokens interface {
		Issue(ctx c.Context, spID, userID uuid.UUID, requestedIP string, ttl time.Duration) (*IssuedPasswordToken, error)
	}
	// statusResolver is any status lookup service (UserStatusService, ...).
	statusResolver interface {
		IDByName(ctx c.Context, name string) (int16, error)
	}
	registrationOTPs interface {
		Reserve(ctx c.Context, purpose string, spID uuid.UUID, recipient string) error
		IssueReserved(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID) (*IssuedOTP, error)
		RevokeQuietly(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID)
		Verify(ctx c.Context, purpose string, spID uuid.UUID, recipient string, deviceID uuid.UUID, code string) (*VerifiedOTP, error)
		RevokeVerifiedQuietly(ctx c.Context, purpose string, spID uuid.UUID, recipient, token string)
		GetVerified(ctx c.Context, purpose string, spID uuid.UUID, recipient, token string) (*VerifiedRecord, error)
		ConsumeVerified(ctx c.Context, purpose string, spID uuid.UUID, recipient, token string) (bool, error)
	}
	Audit interface {
		RecordEvent(ctx c.Context, ev AuditEvent) error
	}
)

// RegistrationService is the end-user registration domain. It holds no
// table of its own: every step is a method call on the service that owns
// it (tenant checks on ServiceProviderService, audit on AuditLogService,
// codes on OTPService, ...), linked in NewServiceContainer.
type RegistrationService struct {
	store             repository.Store
	serviceProviders  registrationTenants
	users             registrationUsers
	devices           registrationDevices
	roles             registrationRoles
	userTypes         registrationUserTypes
	countries         registrationCountries
	userStatuses      statusResolver
	twoFactorStatuses statusResolver
	passwordTokens    registrationPasswordTokens
	passwordSetup     PasswordSetupPolicy
	otps              registrationOTPs
	audit             Audit
	sms               SMSSender
	config            *conf.Config
}

func NewRegistrationService(
	store repository.Store,
	serviceProviders *ServiceProviderService,
	users *UserService,
	devices *DeviceService,
	roles *RoleService,
	userTypes *UserTypeService,
	countries *CountryService,
	userStatuses *UserStatusService,
	twoFactorStatuses *TwoFactorStatusService,
	passwordTokens *PasswordResetTokenService,
	passwordSetup PasswordSetupPolicy,
	otps *OTPService,
	auditLogs *AuditLogService,
	sms SMSSender,
	config *conf.Config,
) *RegistrationService {
	return &RegistrationService{
		store:             store,
		serviceProviders:  serviceProviders,
		users:             users,
		devices:           devices,
		roles:             roles,
		userTypes:         userTypes,
		countries:         countries,
		userStatuses:      userStatuses,
		twoFactorStatuses: twoFactorStatuses,
		passwordTokens:    passwordTokens,
		passwordSetup:     passwordSetup,
		otps:              otps,
		audit:             auditLogs,
		sms:               sms,
		config:            config,
	}
}

// RequestOTP starts registration for a phone number: it checks the tenant
// and that the number is free, registers the caller's device as
// PENDING_VERIFICATION, issues a one-time passcode held against that device
// (stored hashed in Redis, rate limited per phone), records an audit entry,
// and delivers the code by SMS - or, in development, returns it in the
// result instead.
func (s *RegistrationService) RequestOTP(ctx c.Context, in RequestOTPInput) (*RequestOTPResult, error) {
	spIDPtr := ctx.ServiceProviderID()
	if spIDPtr == nil {
		return nil, models.NewAppError(models.CodeServiceProviderHeaderRequired)
	}
	spID := *spIDPtr
	// The caller's device (RequireDevice middleware) is registered as
	// PENDING_VERIFICATION and the OTP is held against it.
	deviceInfo := ctx.DeviceMetaData()
	if deviceInfo == nil {
		return nil, models.NewAppError(models.CodeDeviceIDHeaderRequired)
	}

	// Claim this phone's OTP slot (resend cooldown + hourly cap) atomically
	// in Redis BEFORE any database work: of any number of concurrent
	// requests for one phone exactly one gets past here, the rest are
	// rejected without touching Postgres.
	if err := s.otps.Reserve(ctx, OTPPurposeRegistration, spID, in.PhoneNumber); err != nil {
		return nil, err
	}
	// From here the slot is held. An internal failure releases it so the
	// user can retry at once; a business rejection (phone taken, tenant or
	// device not allowed) keeps the cooldown, which also slows probing.
	release := func(deviceID uuid.UUID) {
		s.otps.RevokeQuietly(ctx, OTPPurposeRegistration, spID, in.PhoneNumber, deviceID)
	}

	// Tenant-scoped reads and writes run in a transaction so row-level
	// security applies to them.
	var device *models.Device
	err := repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
		sp, err := s.serviceProviders.GetActiveByID(ctx, spID)
		if err != nil {
			return fmt.Errorf("registration: loading service provider: %w", err)
		}
		if sp == nil {
			return models.NewAppError(models.CodeServiceProviderNotFound)
		}
		taken, err := s.users.PhoneExists(ctx, spID, in.PhoneNumber)
		if err != nil {
			return fmt.Errorf("registration: checking phone: %w", err)
		}
		if taken {
			return models.NewAppError(models.CodePhoneAlreadyRegistered)
		}
		device, err = s.devices.RegisterPending(ctx, spID, deviceFromInput(*deviceInfo, in))
		if err != nil {
			return fmt.Errorf("registration: registering device: %w", err)
		}
		return nil
	})
	if err != nil {
		if _, isAppErr := models.AsAppError(err); !isAppErr {
			release(uuid.Nil)
		}
		return nil, err
	}

	otp, err := s.otps.IssueReserved(ctx, OTPPurposeRegistration, spID, in.PhoneNumber, device.ID)
	if err != nil {
		release(device.ID)
		return nil, err
	}

	if err := s.audit.RecordEvent(ctx, AuditEvent{
		Action:       "registration.otp_requested",
		ResourceType: "device",
		ResourceID:   &device.ID,
		Payload:      map[string]any{"phone_number": utils.MaskPhone(in.PhoneNumber), "channel": "SMS", "client_device_id": device.ClientDeviceID},
		IPAddress:    in.IPAddress,
		UserAgent:    in.UserAgent,
	}); err != nil {
		release(device.ID)
		return nil, err
	}

	result := &RequestOTPResult{DeviceRecordID: device.ID, ExpiresAt: otp.ExpiresAt, ResendAfter: otp.ResendAfter}

	if s.config.IsDevelopment() {
		result.Code = &otp.Code
		logger.LogInfo(fmt.Sprintf("registration otp issued for %s (development: not sent, returned in response)", utils.MaskPhone(in.PhoneNumber)), ctx.Session())
		return result, nil
	}

	if err := s.sms.Send(ctx, in.PhoneNumber, utils.OtpSMSText(otp.Code, time.Until(otp.ExpiresAt))); err != nil {
		release(device.ID)
		return nil, models.NewAppError(models.CodeOTPDeliveryFailed).WithCause(err)
	}
	logger.LogInfo(fmt.Sprintf("registration otp sent to %s", utils.MaskPhone(in.PhoneNumber)), ctx.Session())
	return result, nil
}

// deviceFromInput maps the request's device headers and caller details to
// a devices row.
func deviceFromInput(d models.DeviceHeaders, in RequestOTPInput) models.Device {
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

type ConfirmOtpResponse struct {
	RegistrationToken string
	ExpiresAt         time.Time
}

func (s *RegistrationService) ConfirmRegistration(ctx c.Context, in ConfirmOtpInput) (*ConfirmOtpResponse, error) {
	spIDPtr := ctx.ServiceProviderID()
	if spIDPtr == nil {
		return nil, models.NewAppError(models.CodeServiceProviderHeaderRequired)
	}
	spID := *spIDPtr
	deviceInfo := ctx.DeviceMetaData()
	if deviceInfo == nil {
		return nil, models.NewAppError(models.CodeDeviceIDHeaderRequired)
	}
	phone := utils.MaskPhone(in.PhoneNumber)

	var (
		device   *models.Device
		verified *VerifiedOTP
		rejected *models.AppError
	)
	err := repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
		d, err := s.devices.GetPending(ctx, spID, deviceInfo.ClientDeviceID)
		if err != nil {
			return fmt.Errorf("registration: loading device: %w", err)
		}
		if d == nil {
			return models.NewAppError(models.CodeInvalidOTP)
		}
		device = d

		// The code is held against devices.id (not the X-Device-ID header).
		v, err := s.otps.Verify(ctx, OTPPurposeRegistration, spID, in.PhoneNumber, d.ID, in.OTP)
		if appErr, ok := models.AsAppError(err); ok {
			rejected = appErr
			if err := s.audit.RecordEvent(ctx, confirmAuditEvent("registration.otp_failed", d, in, phone, appErr.Code)); err != nil {
				logger.LogError(ctx.Session(), fmt.Errorf("registration: recording failed attempt: %w", err))
				return appErr // nothing else to keep: roll back
			}
			return nil
		}
		if err != nil {
			return err
		}
		verified = v
		if err := s.audit.RecordEvent(ctx, confirmAuditEvent("registration.otp_verified", d, in, phone, 0)); err != nil {
			return fmt.Errorf("registration: recording audit: %w", err)
		}
		return nil
	})

	switch {
	case rejected != nil:
		if _, isAppErr := models.AsAppError(err); err != nil && !isAppErr {
			logger.LogError(ctx.Session(), fmt.Errorf("registration: committing failed attempt: %w", err))
		}
		logger.LogInfo(fmt.Sprintf("registration confirm rejected for %s, client device %q: code %d", phone, deviceInfo.ClientDeviceID, rejected.Code), ctx.Session())
		return nil, rejected
	case err != nil:
		if verified != nil {
			s.otps.RevokeVerifiedQuietly(ctx, OTPPurposeRegistration, spID, in.PhoneNumber, verified.Token)
		}
		if appErr, ok := models.AsAppError(err); ok {
			logger.LogInfo(fmt.Sprintf("registration confirm rejected for %s, client device %q: no pending device (code %d)", phone, deviceInfo.ClientDeviceID, appErr.Code), ctx.Session())
		}
		return nil, err
	}

	logger.LogInfo(fmt.Sprintf("registration otp verified for %s, client device %q", phone, device.ClientDeviceID), ctx.Session())
	return &ConfirmOtpResponse{RegistrationToken: verified.Token, ExpiresAt: verified.ExpiresAt}, nil
}

// confirmAuditEvent is the audit row for a confirm attempt; reason is the
// response code of a failed attempt, 0 on success.
func confirmAuditEvent(action string, device *models.Device, in ConfirmOtpInput, maskedPhone string, reason int) AuditEvent {
	payload := map[string]any{"phone_number": maskedPhone, "client_device_id": device.ClientDeviceID}
	if reason != 0 {
		payload["reason"] = reason
	}
	return AuditEvent{
		Action:       action,
		ResourceType: "device",
		ResourceID:   &device.ID,
		Payload:      payload,
		IPAddress:    in.IPAddress,
		UserAgent:    in.UserAgent,
	}
}

// PasswordSetupPolicy is the set-password link sent after registration.
type PasswordSetupPolicy struct {
	TokenTTL time.Duration
	LinkURL  string
}

// const devDefaultPassword = "Password@123"

type RegisterInput struct {
	Request models.InputUserRequest
	// IPAddress and UserAgent describe the caller, for the audit trail.
	IPAddress string
	UserAgent string
}

func (s *RegistrationService) Register(ctx c.Context, in RegisterInput) (*models.RegisterUserResponse, error) {
	spIDPtr := ctx.ServiceProviderID()
	if spIDPtr == nil {
		return nil, models.NewAppError(models.CodeServiceProviderHeaderRequired)
	}
	spID := *spIDPtr
	deviceInfo := ctx.DeviceMetaData()
	if deviceInfo == nil {
		return nil, models.NewAppError(models.CodeDeviceIDHeaderRequired)
	}
	req := in.Request
	phone := utils.MaskPhone(req.PhoneNumber)
	invalidToken := func(reason string) error {
		logger.LogInfo(fmt.Sprintf("registration rejected for %s, client device %q: %s", phone, deviceInfo.ClientDeviceID, reason), ctx.Session())
		return models.NewAppError(models.CodeInvalidRegistrationToken)
	}

	// Cheap Redis check before any hashing or database work.
	rec, err := s.otps.GetVerified(ctx, OTPPurposeRegistration, spID, req.PhoneNumber, req.Token)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.Purpose != OTPPurposeRegistration || rec.SPID != spID || rec.Recipient != req.PhoneNumber {
		return nil, invalidToken("unknown, expired or used token")
	}

	user := req.NewUser()
	if s.config.IsDevelopment() {
		hash, err := utils.HashPassword(s.config.PasswordSetup.DevDefaultPassword)
		if err != nil {
			return nil, fmt.Errorf("registration: hashing default password: %w", err)
		}
		now := time.Now().UTC()
		user.PasswordHash, user.PasswordAlgo, user.PasswordUpdatedAt = hash, utils.PasswordAlgoArgon2id, &now
	}

	var passwordToken *IssuedPasswordToken
	err = repository.RunInTx(ctx, s.store, func(ctx c.Context) error {
		sp, err := s.serviceProviders.GetActiveByID(ctx, spID)
		if err != nil {
			return fmt.Errorf("registration: loading service provider: %w", err)
		}
		if sp == nil {
			return models.NewAppError(models.CodeServiceProviderNotFound)
		}

		// The token is bound to the device that verified the code.
		device, err := s.devices.GetPending(ctx, spID, deviceInfo.ClientDeviceID)
		if err != nil {
			return fmt.Errorf("registration: loading device: %w", err)
		}
		if device == nil || device.ID != rec.DeviceID {
			return invalidToken("no pending device matching the token")
		}

		if err := s.fillUserReferences(ctx, spID, req, user); err != nil {
			return err
		}
		now := time.Now().UTC()
		user.ServiceProviderID = spID
		user.PhoneVerifiedAt = &now

		if err := s.users.CreateUser(ctx, user); err != nil {
			return err
		}
		linked, err := s.devices.ActivateForUser(ctx, device.ID, user.ID)
		if err != nil {
			return fmt.Errorf("registration: activating device: %w", err)
		}
		if !linked {
			return invalidToken("device is no longer pending")
		}

		passwordToken, err = s.passwordTokens.Issue(ctx, spID, user.ID, in.IPAddress, s.passwordSetup.TokenTTL)
		if err != nil {
			return fmt.Errorf("registration: issuing password token: %w", err)
		}

		consumed, err := s.otps.ConsumeVerified(ctx, OTPPurposeRegistration, spID, req.PhoneNumber, req.Token)
		if err != nil {
			return err
		}
		if !consumed {
			return invalidToken("token used concurrently")
		}
		return nil
	})
	if err != nil {
		if appErr, ok := models.AsAppError(err); ok && appErr.Kind == models.KindConflict {
			logger.LogInfo(fmt.Sprintf("registration rejected for %s, client device %q: code %d", phone, deviceInfo.ClientDeviceID, appErr.Code), ctx.Session())
		}
		return nil, err
	}

	logger.LogInfo(fmt.Sprintf("registration completed for %s, user %s, client device %q", phone, user.ID, deviceInfo.ClientDeviceID), ctx.Session())
	res := &models.RegisterUserResponse{UserID: user.ID}

	linkSent := false
	if s.config.IsDevelopment() {
		logger.LogInfo(fmt.Sprintf("registration (development, no SMS): set-password token for user %s: %s", user.ID, passwordToken.Token), ctx.Session())
	} else if err := s.sms.Send(ctx, req.PhoneNumber, utils.SetPasswordSMSText(passwordToken.Token, s.passwordSetup.LinkURL, time.Until(passwordToken.ExpiresAt))); err != nil {
		logger.LogError(ctx.Session(), fmt.Errorf("registration: sending set-password link to %s for user %s: %w", phone, user.ID, err))
	} else {
		linkSent = true
		logger.LogInfo(fmt.Sprintf("registration: set-password link sent to %s", phone), ctx.Session())
	}

	if err := s.audit.RecordEvent(ctx.WithActorID(user.ID), AuditEvent{
		Action:       "registration.completed",
		ResourceType: "user",
		ResourceID:   &user.ID,
		Payload:      map[string]any{"phone_number": utils.MaskPhone(req.PhoneNumber), "client_device_id": deviceInfo.ClientDeviceID, "channel": "SMS", "link_sent": linkSent},
		IPAddress:    in.IPAddress,
		UserAgent:    in.UserAgent,
	}); err != nil {
		logger.LogError(ctx.Session(), fmt.Errorf("registration: recording audit for user %s: %w", user.ID, err))
	}
	return res, nil
}

func (s *RegistrationService) fillUserReferences(ctx c.Context, spID uuid.UUID, req models.InputUserRequest, user *models.User) error {
	role, err := s.roles.GetActiveTenantRole(ctx, spID, models.RoleCustomer)
	if err != nil {
		return fmt.Errorf("registration: loading role: %w", err)
	}
	if role == nil {
		return fmt.Errorf("registration: tenant %s has no active %s role", spID, models.RoleCustomer)
	}
	userType, err := s.userTypes.GetActiveTenantType(ctx, spID, models.UserTypeCustomer)
	if err != nil {
		return fmt.Errorf("registration: loading user type: %w", err)
	}
	if userType == nil {
		return fmt.Errorf("registration: tenant %s has no active %s user type", spID, models.UserTypeCustomer)
	}
	statusID, err := s.userStatuses.IDByName(ctx, models.UserStatusActive)
	if err != nil {
		return fmt.Errorf("registration: resolving user status: %w", err)
	}
	twoFactorID, err := s.twoFactorStatuses.IDByName(ctx, models.TwoFactorStatusDisabled)
	if err != nil {
		return fmt.Errorf("registration: resolving two-factor status: %w", err)
	}
	phoneNumberParsed, err := phonenumbers.Parse(req.PhoneNumber, "ZZ")
	if err != nil {
		return fmt.Errorf("registration: parsing phone number: %w", err)
	}
	region := phonenumbers.GetRegionCodeForNumber(phoneNumberParsed)
	if region != "" {
		country, err := s.countries.GetActiveByAlpha2(ctx, region)
		if err != nil {
			return fmt.Errorf("registration: loading country: %w", err)
		}
		if country == nil {
			return models.NewAppError(models.CodeInvalidCountryCode)
		}
		user.CountryID = &country.ID
	}

	user.RoleID = role.ID
	user.UserTypeID = &userType.ID
	user.StatusID = statusID
	user.TwoFactorStatusID = twoFactorID
	return nil
}
