package service

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
	utils "ofc-user-service/utils"
)

type UserService struct{ *CRUDService[models.User] }

func NewUserService(store repository.Store) *UserService {
	return &UserService{NewCRUDService[models.User](store)}
}

func (s *UserService) PhoneExists(ctx c.Context, spID uuid.UUID, phone string) (bool, error) {
	return s.Exists(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("service_provider_id", spID),
		repository.Eq("phone_number", phone),
	}})
}

func (s *UserService) FindByPhone(ctx c.Context, spID uuid.UUID, phone string) (*models.User, error) {
	user, err := s.Get(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("service_provider_id", spID),
		repository.Eq("phone_number", phone),
	}})
	if err != nil {
		return nil, fmt.Errorf("user: finding by phone: %w", err)
	}
	return user, nil
}

// uniqueUserCodes maps the users unique indexes to the conflict a client
// sees when it loses to an existing (or concurrently created) user.
var uniqueUserCodes = map[string]models.ResponseCode{
	"uq_users_active_phone":    models.CodePhoneAlreadyRegistered,
	"uq_users_active_email":    models.CodeEmailAlreadyRegistered,
	"uq_users_active_username": models.CodeUsernameTaken,
}

// CreateUser inserts user. The unique indexes decide races: a duplicate
// phone, email or username (per tenant, case-insensitive for email and
// username) returns its conflict AppError. Must run inside RunInTx (RLS);
// after a conflict the transaction is aborted and must be rolled back.
func (s *UserService) CreateUser(ctx c.Context, user *models.User) error {
	err := s.Create(ctx, user)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		if code, ok := uniqueUserCodes[pgErr.ConstraintName]; ok {
			return models.NewAppError(code).WithCause(err)
		}
	}
	if err != nil {
		return err
	}
	return nil
}

// SetPassword stores a new password hash (from utils.HashPassword) for the
// user. It reports false when no such (non-deleted) user exists. Must run
// inside RunInTx (RLS).
func (s *UserService) SetPassword(ctx c.Context, userID uuid.UUID, passwordHash, algo string) (bool, error) {
	n, err := s.Update(ctx, repository.QueryOptions{Filters: []repository.Filter{repository.Eq("id", userID)}}, map[string]interface{}{
		"password_hash":       passwordHash,
		"password_algo":       algo,
		"password_updated_at": time.Now().UTC(),
	})
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (s *UserService) RecordFailedLogin(ctx c.Context, userID uuid.UUID) (int, error) {
	var counts []int
	if err := repository.DBFrom(ctx, s.store).Raw(`
UPDATE users SET failed_login_attempts = failed_login_attempts + 1, updated_at = now()
WHERE id = ? AND deleted_at IS NULL
RETURNING failed_login_attempts`, userID).Scan(&counts).Error; err != nil {
		return 0, fmt.Errorf("user: recording failed login: %w", err)
	}
	if len(counts) == 0 {
		return 0, nil
	}
	return counts[0], nil
}

func (s *UserService) RecordSuccessfulLogin(ctx c.Context, userID uuid.UUID, ip string) error {
	if err := repository.DBFrom(ctx, s.store).Exec(`
UPDATE users
SET failed_login_attempts = 0, locked_until = NULL, last_login_at = now(), last_login_ip = ?::inet, updated_at = now()
WHERE id = ? AND deleted_at IS NULL`, utils.IPString(ip), userID).Error; err != nil {
		return fmt.Errorf("user: recording successful login: %w", err)
	}
	return nil
}
