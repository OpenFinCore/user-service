package service

import (
	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
)

type RoleService struct{ *CRUDService[models.Role] }

func NewRoleService(store repository.Store) *RoleService {
	return &RoleService{NewCRUDService[models.Role](store)}
}
func (s *RoleService) GetActiveTenantRole(ctx c.Context, spID uuid.UUID, name string) (*models.Role, error) {
	return s.Get(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("service_provider_id", spID),
		repository.Eq("name", name),
		repository.Eq("is_active", true),
	}})
}
