package router

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	c "ofc-user-service/context"
	"ofc-user-service/handlers"
	"ofc-user-service/models"
	"ofc-user-service/service"
)

// Route tests for POST /v1/users/login through the real middleware chain
// and handler, with a fake login service.

const (
	loginPath      = "/v1/users/login"
	validLoginBody = `{"phone_number":"+923001234567","password":"Password@123","password_type":"PASSWORD"}`
)

type fakeLogin struct {
	called bool
	got    service.LoginInput
	gotCtx c.Context
	res    *models.LoginResponse
	err    error
}

func (f *fakeLogin) Login(ctx c.Context, in service.LoginInput) (*models.LoginResponse, error) {
	f.called, f.got, f.gotCtx = true, in, ctx
	if f.err != nil {
		return nil, f.err
	}
	if f.res != nil {
		return f.res, nil
	}
	return &models.LoginResponse{Tokens: &models.LoginTokens{
		AccessToken: "jwt", TokenType: "Bearer", ExpiresIn: 900, RefreshToken: "opaque", RefreshExpiresIn: 2592000,
	}}, nil
}

func newLoginAPI(t *testing.T, l *fakeLogin) http.Handler {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return newAPI(service.NewAuthService(client, 5*time.Minute), Handler{
		Registration: handlers.NewRegistrationHandler(&fakeRegistration{}, testConfig),
		Password:     handlers.NewPasswordHandler(&fakePasswords{}),
		Login:        handlers.NewLoginHandler(l),
	})
}

func postLogin(t *testing.T, api http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	return postTo(t, api, loginPath, uuid.NewString(), body)
}

func TestLogin_Success(t *testing.T) {
	l := &fakeLogin{}
	api := newLoginAPI(t, l)
	tenant := uuid.New()

	req := httptest.NewRequest(http.MethodPost, loginPath, strings.NewReader(
		`{"phone_number":" +92 300-1234567 ","password":" Password@123 ","password_type":"PASSWORD"}`))
	req.Header.Set(service.HeaderRequestID, uuid.NewString())
	req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set(service.HeaderServiceProvider, tenant.String())
	req.Header.Set("User-Agent", "ofc-app/1.0")
	setDeviceHeaders(req)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)

	wantCode(t, rec, http.StatusOK, models.CodeSuccess)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("tokens must not be cached, Cache-Control=%q", rec.Header().Get("Cache-Control"))
	}
	data := envelope(t, rec)["data"].(map[string]any)
	tokens, ok := data["tokens"].(map[string]any)
	if !ok || tokens["access_token"] != "jwt" || tokens["token_type"] != "Bearer" || tokens["expires_in"] != float64(900) ||
		tokens["refresh_token"] != "opaque" || tokens["refresh_expires_in"] != float64(2592000) {
		t.Fatalf("data %v", data)
	}
	if _, ok := data["challenge"]; ok {
		t.Fatal("no challenge for PASSWORD")
	}

	// What reached the service: normalised phone, password as typed,
	// network details, tenant and device from the headers.
	if l.got.PhoneNumber != "+923001234567" || l.got.Password != " Password@123 " || l.got.PasswordType != models.PasswordTypePassword ||
		l.got.IPAddress != "192.0.2.1" || l.got.UserAgent != "ofc-app/1.0" {
		t.Fatalf("service got %+v", l.got)
	}
	if sp := l.gotCtx.ServiceProviderID(); sp == nil || *sp != tenant {
		t.Fatalf("tenant not in context: %v", sp)
	}
	if d := l.gotCtx.DeviceMetaData(); d == nil || d.ClientDeviceID != "device-abc" || d.DeviceType != "MOBILE_ANDROID" {
		t.Fatalf("device not in context: %+v", d)
	}
}

func TestLogin_BiometricReachesService(t *testing.T) {
	l := &fakeLogin{err: models.NewAppError(models.CodeLoginMethodNotAvailable)}
	rec := postLogin(t, newLoginAPI(t, l), `{"phone_number":"+923001234567","password_type":"BIOMETRIC"}`)
	wantCode(t, rec, http.StatusBadRequest, models.CodeLoginMethodNotAvailable)
	if !l.called || l.got.Password != "" || l.got.PasswordType != models.PasswordTypeBiometric {
		t.Fatalf("BIOMETRIC is validated and dispatched by the service, got %+v", l.got)
	}
}

func TestLogin_InvalidBody(t *testing.T) {
	cases := []struct {
		name, body string
		status     int
		want       models.ResponseCode
	}{
		{"phone missing", `{"password":"x","password_type":"PASSWORD"}`, http.StatusBadRequest, models.CodePhoneNumberRequired},
		{"phone invalid", `{"phone_number":"0300","password":"x","password_type":"PASSWORD"}`, http.StatusBadRequest, models.CodePhoneNumberInvalid},
		{"type missing", `{"phone_number":"+923001234567","password":"x"}`, http.StatusBadRequest, models.CodeInvalidPasswordType},
		{"type unknown", `{"phone_number":"+923001234567","password":"x","password_type":"PIN"}`, http.StatusBadRequest, models.CodeInvalidPasswordType},
		{"password missing", `{"phone_number":"+923001234567","password_type":"PASSWORD"}`, http.StatusBadRequest, models.CodePasswordRequired},
		{"password too long", `{"phone_number":"+923001234567","password":"` + strings.Repeat("a", 129) + `","password_type":"PASSWORD"}`, http.StatusBadRequest, models.CodeInvalidPassword},
		{"unknown field", `{"phone_number":"+923001234567","password":"x","password_type":"PASSWORD","admin":true}`, http.StatusBadRequest, models.CodeInvalidRequestBody},
		{"wrong type", `{"phone_number":923001234567,"password":"x","password_type":"PASSWORD"}`, http.StatusBadRequest, models.CodeInvalidRequestBody},
		{"not json", `phone=+923001234567`, http.StatusBadRequest, models.CodeInvalidRequestBody},
		{"empty body", ``, http.StatusBadRequest, models.CodeInvalidRequestBody},
		{"two objects", validLoginBody + validLoginBody, http.StatusBadRequest, models.CodeInvalidRequestBody},
		{"too large", `{"phone_number":"+923001234567","password":"` + strings.Repeat("a", 17<<10) + `","password_type":"PASSWORD"}`, http.StatusBadRequest, models.CodeRequestBodyTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := &fakeLogin{}
			rec := postLogin(t, newLoginAPI(t, l), tc.body)
			if rec.Code != tc.status {
				t.Fatalf("want HTTP %d, got %d %s", tc.status, rec.Code, rec.Body.String())
			}
			wantCode(t, rec, tc.status, tc.want)
			if l.called {
				t.Fatal("an invalid request must not reach the service")
			}
		})
	}
}

func TestLogin_RequiredHeaders(t *testing.T) {
	cases := []struct {
		header string
		want   models.ResponseCode
	}{
		{service.HeaderRequestID, models.CodeRequestIDHeaderRequired},
		{service.HeaderServiceProvider, models.CodeServiceProviderHeaderRequired},
		{service.HeaderDeviceID, models.CodeDeviceIDHeaderRequired},
		{service.HeaderDeviceType, models.CodeDeviceTypeHeaderRequired},
	}
	for _, tc := range cases {
		t.Run(tc.header, func(t *testing.T) {
			l := &fakeLogin{}
			rec := postWithout(t, newLoginAPI(t, l), loginPath, validLoginBody, tc.header)
			wantCode(t, rec, http.StatusBadRequest, tc.want)
			if l.called {
				t.Fatal("must not reach the service")
			}
		})
	}
}

func TestLogin_TimestampInMillisecondsRejected(t *testing.T) {
	l := &fakeLogin{}
	req := httptest.NewRequest(http.MethodPost, loginPath, strings.NewReader(validLoginBody))
	req.Header.Set(service.HeaderRequestID, uuid.NewString())
	req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().UnixMilli(), 10))
	req.Header.Set(service.HeaderServiceProvider, uuid.NewString())
	setDeviceHeaders(req)
	rec := httptest.NewRecorder()
	newLoginAPI(t, l).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || l.called {
		t.Fatalf("want 400 and no service call, got %d", rec.Code)
	}
}

func TestLogin_ReplayedRequestIDRejected(t *testing.T) {
	l := &fakeLogin{}
	api := newLoginAPI(t, l)
	id, tenant := uuid.NewString(), uuid.NewString()
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, loginPath, strings.NewReader(validLoginBody))
		req.Header.Set(service.HeaderRequestID, id)
		req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
		req.Header.Set(service.HeaderServiceProvider, tenant)
		setDeviceHeaders(req)
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec
	}
	if rec := send(); rec.Code != http.StatusOK {
		t.Fatalf("first: %d", rec.Code)
	}
	l.called = false
	rec := send()
	wantCode(t, rec, http.StatusConflict, models.CodeDuplicateRequest)
	if l.called {
		t.Fatal("a replay must not reach the service")
	}
}

func TestLogin_ErrorMapping(t *testing.T) {
	cases := []struct {
		err        error
		status     int
		want       models.ResponseCode
		retryAfter string
	}{
		{models.NewAppError(models.CodeInvalidCredentials), http.StatusUnauthorized, models.CodeInvalidCredentials, ""},
		{models.NewAppError(models.CodeAccountLocked).WithRetryAfter(15 * time.Minute), http.StatusForbidden, models.CodeAccountLocked, "900"},
		{models.NewAppError(models.CodeAccountNotActive), http.StatusForbidden, models.CodeAccountNotActive, ""},
		{models.NewAppError(models.CodeDeviceNotAllowed), http.StatusForbidden, models.CodeDeviceNotAllowed, ""},
		{models.NewAppError(models.CodeServiceProviderNotFound), http.StatusNotFound, models.CodeServiceProviderNotFound, ""},
		{models.NewAppError(models.CodeServiceUnavailable), http.StatusServiceUnavailable, models.CodeServiceUnavailable, ""},
		{errors.New("login: finding user: secret-internal-detail"), http.StatusInternalServerError, models.CodeInternal, ""},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.want.Code), func(t *testing.T) {
			rec := postLogin(t, newLoginAPI(t, &fakeLogin{err: tc.err}), validLoginBody)
			wantCode(t, rec, tc.status, tc.want)
			if got := rec.Header().Get("Retry-After"); got != tc.retryAfter {
				t.Fatalf("Retry-After = %q, want %q", got, tc.retryAfter)
			}
			if strings.Contains(rec.Body.String(), "secret-internal-detail") {
				t.Fatal("internal error text must not reach the client")
			}
			if envelope(t, rec)["data"] != nil {
				t.Fatal("errors carry no data")
			}
		})
	}
}

func TestLogin_RateLimitedPerDevice(t *testing.T) {
	l := &fakeLogin{}
	api := newLoginAPI(t, l)
	tenant := uuid.NewString()
	for i := 0; i < service.DefaultRateLimits["login:device"].Limit; i++ {
		if rec := postTo(t, api, loginPath, tenant, validLoginBody); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, rec.Code)
		}
	}
	l.called = false
	rec := postTo(t, api, loginPath, tenant, validLoginBody)
	wantCode(t, rec, http.StatusTooManyRequests, models.CodeTooManyRequests)
	if l.called || rec.Header().Get("Retry-After") == "" {
		t.Fatal("over the device limit: not served, Retry-After set")
	}

	// Same device id under another tenant has its own budget.
	if rec := postTo(t, api, loginPath, uuid.NewString(), validLoginBody); rec.Code != http.StatusOK {
		t.Fatalf("another tenant: %d", rec.Code)
	}
}

func TestLogin_RateLimitedPerIP(t *testing.T) {
	l := &fakeLogin{}
	api := newLoginAPI(t, l)
	// Distinct tenants so the device limit never triggers first.
	for i := 0; i < service.DefaultRateLimits["login:ip"].Limit; i++ {
		postTo(t, api, loginPath, uuid.NewString(), validLoginBody)
	}
	l.called = false
	rec := postTo(t, api, loginPath, uuid.NewString(), validLoginBody)
	wantCode(t, rec, http.StatusTooManyRequests, models.CodeTooManyRequests)
	if l.called || rec.Header().Get("Retry-After") == "" {
		t.Fatal("over the IP limit: not served, Retry-After set")
	}
}

func TestLogin_OnlyPOST(t *testing.T) {
	l := &fakeLogin{}
	req := httptest.NewRequest(http.MethodGet, loginPath, nil)
	req.Header.Set(service.HeaderRequestID, uuid.NewString())
	req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
	rec := httptest.NewRecorder()
	newLoginAPI(t, l).ServeHTTP(rec, req)
	if rec.Code == http.StatusOK || l.called {
		t.Fatalf("GET must not be served, got %d", rec.Code)
	}
}
