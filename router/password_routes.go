package router

import (
	"fmt"
	"net/http"

	"ofc-user-service/handlers"
	"ofc-user-service/service"
)

// registerPasswordRoutes mounts the password APIs. They are tenant scoped
// but not device bound: admin-onboarded users set their password from any
// browser or device.
func registerPasswordRoutes(mux *http.ServeMux, auth *service.AuthService, h *handlers.PasswordHandler, urlPrefix string) {
	mux.Handle(fmt.Sprintf("POST %s/set-password", urlPrefix), chain(h.SetPassword,
		auth.RateLimit("set-password:ip", service.ByClientIP),
		auth.RequireTenant,
	))

	mux.Handle(fmt.Sprintf("POST %s/forget-password", urlPrefix), chain(h.ForgetPassword,
		auth.RateLimit("forget-password:ip", service.ByClientIP),
		auth.RequireTenant,
	))
}
