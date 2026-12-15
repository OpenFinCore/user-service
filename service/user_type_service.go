package service

import (
	"fmt"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
)

type UserTypeService struct {
	*CRUDService[models.UserType]
	statuses *UserTypeStatusService
}

func NewUserTypeService(store repository.Store, statuses *UserTypeStatusService) *UserTypeService {
	return &UserTypeService{CRUDService: NewCRUDService[models.UserType](store), statuses: statuses}
}

func (s *UserTypeService) GetActiveTenantType(ctx c.Context, spID uuid.UUID, name string) (*models.UserType, error) {
	activeID, err := s.statuses.IDByName(ctx, models.UserTypeStatusActive)
	if err != nil {
		return nil, fmt.Errorf("user type: resolving status: %w", err)
	}
	return s.Get(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("service_provider_id", spID),
		repository.Eq("name", name),
		repository.Eq("status_id", activeID),
	}})
}
