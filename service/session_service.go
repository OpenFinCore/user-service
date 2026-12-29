package service

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	utils "ofc-user-service/utils"
)

// UserSessionService owns user_sessions: one row per login, per device.
type UserSessionService struct {
	*CRUDService[models.UserSession]
	statuses *SessionStatusService
}

func NewUserSessionService(store repository.Store, statuses *SessionStatusService) *UserSessionService {
	return &UserSessionService{CRUDService: NewCRUDService[models.UserSession](store), statuses: statuses}
}

// StartSessionInput describes a new session.
type StartSessionInput struct {
	TenantID  uuid.UUID
	UserID    uuid.UUID
	DeviceID  uuid.UUID
	IPAddress string
	UserAgent string
	ExpiresAt time.Time
}

func (s *UserSessionService) Start(ctx c.Context, in StartSessionInput) (*models.UserSession, error) {
	activeID, err := s.statuses.IDByName(ctx, models.SessionStatusActive)
	if err != nil {
		return nil, fmt.Errorf("session: resolving status: %w", err)
	}
	deviceID := in.DeviceID
	session := &models.UserSession{
		ServiceProviderID: in.TenantID,
		UserID:            in.UserID,
		DeviceID:          &deviceID,
		StatusID:          activeID,
		IPAddress:         utils.IPString(in.IPAddress),
		UserAgent:         utils.OptionalString(utils.Truncate(strings.TrimSpace(in.UserAgent), 512)),
		IssuedAt:          time.Now().UTC(),
		ExpiresAt:         in.ExpiresAt,
	}
	if err := s.Create(ctx, session); err != nil {
		return nil, fmt.Errorf("session: creating: %w", err)
	}
	return session, nil
}

// revoked_at is never earlier than issued_at (chk_session_revoked):
// issued_at comes from the app clock, now() from the database clock at the
// start of the transaction, and the two can disagree.
const revokeDeviceSessionsSQL = `
UPDATE user_sessions SET status_id = ?, revoked_at = GREATEST(now(), issued_at)
WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL
RETURNING id`

func (s *UserSessionService) RevokeActiveForDevice(ctx c.Context, userID, deviceID uuid.UUID) ([]uuid.UUID, error) {
	revokedID, err := s.statuses.IDByName(ctx, models.SessionStatusRevoked)
	if err != nil {
		return nil, fmt.Errorf("session: resolving status: %w", err)
	}
	var ids []uuid.UUID
	if err := repository.DBFrom(ctx, s.store).Raw(revokeDeviceSessionsSQL, revokedID, userID, deviceID).Scan(&ids).Error; err != nil {
		return nil, fmt.Errorf("session: revoking device sessions: %w", err)
	}
	return ids, nil
}

type RefreshTokenService struct {
	*CRUDService[models.RefreshToken]
	statuses *RefreshTokenStatusService
}

func NewRefreshTokenService(store repository.Store, statuses *RefreshTokenStatusService) *RefreshTokenService {
	return &RefreshTokenService{CRUDService: NewCRUDService[models.RefreshToken](store), statuses: statuses}
}

type IssuedRefreshToken struct {
	Token     string
	ExpiresAt time.Time
}

func (s *RefreshTokenService) Issue(ctx c.Context, spID, sessionID uuid.UUID, expiresAt time.Time) (*IssuedRefreshToken, error) {
	activeID, err := s.statuses.IDByName(ctx, models.RefreshTokenStatusActive)
	if err != nil {
		return nil, fmt.Errorf("refresh token: resolving status: %w", err)
	}
	token, hash, err := newOpaqueToken()
	if err != nil {
		return nil, fmt.Errorf("refresh token: generating: %w", err)
	}
	row := &models.RefreshToken{
		ServiceProviderID: spID,
		SessionID:         sessionID,
		TokenHash:         hash,
		StatusID:          activeID,
		IssuedAt:          time.Now().UTC(),
		ExpiresAt:         expiresAt,
	}
	if err := s.Create(ctx, row); err != nil {
		return nil, fmt.Errorf("refresh token: creating: %w", err)
	}
	return &IssuedRefreshToken{Token: token, ExpiresAt: expiresAt}, nil
}

func (s *RefreshTokenService) RevokeForSessions(ctx c.Context, sessionIDs []uuid.UUID) error {
	if len(sessionIDs) == 0 {
		return nil
	}
	revokedID, err := s.statuses.IDByName(ctx, models.RefreshTokenStatusRevoked)
	if err != nil {
		return fmt.Errorf("refresh token: resolving status: %w", err)
	}
	if err := repository.DBFrom(ctx, s.store).Exec(
		`UPDATE refresh_tokens SET status_id = ?, revoked_at = now() WHERE session_id IN ? AND revoked_at IS NULL`,
		revokedID, sessionIDs,
	).Error; err != nil {
		return fmt.Errorf("refresh token: revoking: %w", err)
	}
	return nil
}
