package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	utils "ofc-user-service/utils"
)

// PasswordResetTokenService owns password_reset_tokens: single-use links
// that let a user set (after registration or admin onboarding) or reset a
// password. Only sha256(token) is stored; the plain token is returned once
// to be delivered to the user.
type PasswordResetTokenService struct {
	*CRUDService[models.PasswordResetToken]
	statuses *PasswordResetTokenStatusService
}

func NewPasswordResetTokenService(store repository.Store, statuses *PasswordResetTokenStatusService) *PasswordResetTokenService {
	return &PasswordResetTokenService{CRUDService: NewCRUDService[models.PasswordResetToken](store), statuses: statuses}
}

// IssuedPasswordToken is a freshly issued token; Token is the plain value.
type IssuedPasswordToken struct {
	Token     string
	ExpiresAt time.Time
}

// Issue creates a PENDING token for userID valid for ttl, after expiring
// the user's older pending tokens (only the newest link works). Must run
// inside RunInTx: the table is tenant-scoped by row-level security.
func (s *PasswordResetTokenService) Issue(ctx c.Context, spID, userID uuid.UUID, requestedIP string, ttl time.Duration) (*IssuedPasswordToken, error) {
	pendingID, expiredID, err := s.statusIDs(ctx, models.PasswordTokenStatusPending, models.PasswordTokenStatusExpired)
	if err != nil {
		return nil, err
	}
	if _, err := s.Update(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("user_id", userID),
		repository.Eq("status_id", pendingID),
	}}, map[string]interface{}{"status_id": expiredID}); err != nil {
		return nil, fmt.Errorf("password token: expiring older tokens: %w", err)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("password token: generating: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now().UTC()
	row := &models.PasswordResetToken{
		ServiceProviderID: spID,
		UserID:            userID,
		TokenHash:         hashPasswordToken(token),
		StatusID:          pendingID,
		RequestedIP:       utils.IPString(requestedIP),
		CreatedAt:         now,
		ExpiresAt:         now.Add(ttl),
	}
	if err := s.Create(ctx, row); err != nil {
		return nil, fmt.Errorf("password token: creating: %w", err)
	}
	return &IssuedPasswordToken{Token: token, ExpiresAt: row.ExpiresAt}, nil
}

// consumePasswordTokenSQL marks a pending, unexpired token USED in one
// statement, so of concurrent uses exactly one gets the row back.
const consumePasswordTokenSQL = `
UPDATE password_reset_tokens
SET status_id = ?, used_at = now()
WHERE token_hash = ? AND status_id = ? AND used_at IS NULL AND expires_at > now()
RETURNING user_id`

// Consume uses up token and returns the user it belongs to, or nil if the
// token is unknown, expired, used or superseded. The user's other pending
// tokens are expired with it. Must run inside RunInTx (RLS).
func (s *PasswordResetTokenService) Consume(ctx c.Context, token string) (*uuid.UUID, error) {
	pendingID, usedID, err := s.statusIDs(ctx, models.PasswordTokenStatusPending, models.PasswordTokenStatusUsed)
	if err != nil {
		return nil, err
	}
	var users []uuid.UUID
	if err := repository.DBFrom(ctx, s.store).Raw(consumePasswordTokenSQL, usedID, hashPasswordToken(token), pendingID).Scan(&users).Error; err != nil {
		return nil, fmt.Errorf("password token: consuming: %w", err)
	}
	if len(users) == 0 {
		return nil, nil
	}
	userID := users[0]

	expiredID, err := s.statuses.IDByName(ctx, models.PasswordTokenStatusExpired)
	if err != nil {
		return nil, fmt.Errorf("password token: resolving status: %w", err)
	}
	if _, err := s.Update(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("user_id", userID),
		repository.Eq("status_id", pendingID),
	}}, map[string]interface{}{"status_id": expiredID}); err != nil {
		return nil, fmt.Errorf("password token: expiring other tokens: %w", err)
	}
	return &userID, nil
}

func (s *PasswordResetTokenService) statusIDs(ctx c.Context, a, b string) (int16, int16, error) {
	idA, err := s.statuses.IDByName(ctx, a)
	if err != nil {
		return 0, 0, fmt.Errorf("password token: resolving status: %w", err)
	}
	idB, err := s.statuses.IDByName(ctx, b)
	if err != nil {
		return 0, 0, fmt.Errorf("password token: resolving status: %w", err)
	}
	return idA, idB, nil
}

func hashPasswordToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
