package handlers

import (
	"net/http"

	c "ofc-user-service/context"
	"ofc-user-service/models"
	"ofc-user-service/service"
)

type passwordService interface {
	SetPassword(ctx c.Context, in service.SetPasswordInput) error
	ForgetPassword(ctx c.Context, in service.ForgetPasswordInput) (*service.ForgetPasswordResult, error)
}

type PasswordHandler struct {
	passwords passwordService
}

func NewPasswordHandler(passwords passwordService) *PasswordHandler {
	return &PasswordHandler{passwords: passwords}
}

func (h *PasswordHandler) ForgetPassword(w http.ResponseWriter, r *http.Request) {
	var req models.ForgetPasswordRequest
	if err := service.DecodeJSON(w, r, &req); err != nil {
		service.WriteError(w, r, err)
		return
	}
	if err := req.Validate(); err != nil {
		service.WriteError(w, r, err)
		return
	}

	res, err := h.passwords.ForgetPassword(service.AppContext(r), service.ForgetPasswordInput{
		PhoneNumber: req.PhoneNumber,
		IPAddress:   service.ClientIP(r),
		UserAgent:   r.UserAgent(),
	})
	if err != nil {
		service.WriteError(w, r, err)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	service.WriteSuccess(w, http.StatusAccepted, models.ForgetPasswordResponse{PasswordToken: res.Token})
}

// SetPassword sets the password with the token from the set-password link.
func (h *PasswordHandler) SetPassword(w http.ResponseWriter, r *http.Request) {
	var req models.SetPasswordRequest
	if err := service.DecodeJSON(w, r, &req); err != nil {
		service.WriteError(w, r, err)
		return
	}
	if err := req.Validate(); err != nil {
		service.WriteError(w, r, err)
		return
	}

	// The tenant reaches the service on AppContext (RequireTenant).
	if err := h.passwords.SetPassword(service.AppContext(r), service.SetPasswordInput{
		Token:     req.Token,
		Password:  req.Password,
		IPAddress: service.ClientIP(r),
		UserAgent: r.UserAgent(),
	}); err != nil {
		service.WriteError(w, r, err)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	service.WriteSuccess(w, http.StatusOK, nil)
}
