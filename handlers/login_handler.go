package handlers

import (
	"net/http"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/service"
)

type loginService interface {
	Login(ctx c.Context, in service.LoginInput) (*models.LoginResponse, error)
}

type LoginHandler struct {
	loginService loginService
}

func NewLoginHandler(loginService loginService) *LoginHandler {
	return &LoginHandler{loginService: loginService}
}

func (h *LoginHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req models.LoginRequest
	if err := service.DecodeJSON(w, r, &req); err != nil {
		service.WriteError(w, r, err)
		return
	}
	if err := req.Validate(); err != nil {
		service.WriteError(w, r, err)
		return
	}

	res, err := h.loginService.Login(service.AppContext(r), service.LoginInput{
		PhoneNumber:  req.PhoneNumber,
		Password:     req.Password,
		PasswordType: req.PasswordType,
		IPAddress:    service.ClientIP(r),
		UserAgent:    r.UserAgent(),
	})
	if err != nil {
		service.WriteError(w, r, err)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	service.WriteSuccess(w, http.StatusOK, res)
}
