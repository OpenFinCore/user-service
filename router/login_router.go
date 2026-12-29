package router

import (
	"fmt"
	"net/http"

	"ofc-user-service/handlers"
	"ofc-user-service/service"
)

func loginRoutes(mux *http.ServeMux, auth *service.AuthService, h *handlers.LoginHandler, urlPrefix string) {
	mux.Handle(fmt.Sprintf("POST %s/login", urlPrefix), chain(h.Login,
		auth.RateLimit("login:ip", service.ByClientIP),
		auth.RequireTenant,
		auth.RequireDevice,
		auth.RateLimit("login:device", service.ByDevice),
	))

}
