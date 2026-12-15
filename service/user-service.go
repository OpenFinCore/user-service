package service

import (
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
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
