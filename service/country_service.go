package service

import (
	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/repository"
)

type CountryService struct{ *CRUDService[models.Country] }

func NewCountryService(store repository.Store) *CountryService {
	return &CountryService{NewCRUDService[models.Country](store)}
}

func (s *CountryService) GetActiveByAlpha2(ctx c.Context, code string) (*models.Country, error) {
	return s.Get(ctx, repository.QueryOptions{Filters: []repository.Filter{
		repository.Eq("iso_alpha2", code),
		repository.Eq("is_active", true),
	}})
}
