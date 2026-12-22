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

// Route tests for POST /v1/users/set-password and /forget-password through
// the real middleware chain and handler, with a fake password service.

const (
	setPasswordPath    = "/v1/users/set-password"
	forgetPasswordPath = "/v1/users/forget-password"
)

type fakePasswords struct {
	setCalled bool
	gotSet    service.SetPasswordInput
	setErr    error

	forgetCalled bool
	gotForget    service.ForgetPasswordInput
	forgetRes    *service.ForgetPasswordResult
	forgetErr    error
	gotCtx       c.Context
}

func (f *fakePasswords) SetPassword(ctx c.Context, in service.SetPasswordInput) error {
	f.setCalled, f.gotSet, f.gotCtx = true, in, ctx
	return f.setErr
}

func (f *fakePasswords) ForgetPassword(ctx c.Context, in service.ForgetPasswordInput) (*service.ForgetPasswordResult, error) {
	f.forgetCalled, f.gotForget, f.gotCtx = true, in, ctx
	if f.forgetErr != nil {
		return nil, f.forgetErr
	}
	if f.forgetRes == nil {
		return &service.ForgetPasswordResult{}, nil
	}
	return f.forgetRes, nil
}

func newPasswordAPI(t *testing.T, pw *fakePasswords) http.Handler {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return newAPI(service.NewAuthService(client, 5*time.Minute), Handler{
		Registration: handlers.NewRegistrationHandler(&fakeRegistration{}, testConfig),
		Password:     handlers.NewPasswordHandler(pw),
	})
}

// postWithout sends a POST with valid guard, tenant and device headers
// minus the named ones.
func postWithout(t *testing.T, api http.Handler, path, body string, without ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(service.HeaderRequestID, uuid.NewString())
	req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set(service.HeaderServiceProvider, uuid.NewString())
	setDeviceHeaders(req)
	for _, h := range without {
		req.Header.Del(h)
	}
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	return rec
}

// ---- set-password ---------------------------------------------------------

const validSetBody = `{"token":"the-token","password":"New#Password1"}`

func TestSetPassword_OK(t *testing.T) {
	pw := &fakePasswords{}
	tenant := uuid.New()

	rec := postTo(t, newPasswordAPI(t, pw), setPasswordPath, tenant.String(), validSetBody)

	wantCode(t, rec, http.StatusOK, models.CodeSuccess)
	if envelope(t, rec)["data"] != nil || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("want empty data and no-store, got %s", rec.Body)
	}
	if !pw.setCalled || pw.gotSet.Token != "the-token" || pw.gotSet.Password != "New#Password1" || *pw.gotCtx.ServiceProviderID() != tenant {
		t.Fatalf("request not passed through: %+v", pw.gotSet)
	}
}

// Admin-onboarded users set their password from any browser: no device
// headers needed.
func TestSetPassword_NoDeviceHeadersNeeded(t *testing.T) {
	rec := postWithout(t, newPasswordAPI(t, &fakePasswords{}), setPasswordPath, validSetBody,
		service.HeaderDeviceID, service.HeaderDeviceType, service.HeaderOSName)
	wantCode(t, rec, http.StatusOK, models.CodeSuccess)
}

func TestSetPassword_RequiresTenant(t *testing.T) {
	rec := postWithout(t, newPasswordAPI(t, &fakePasswords{}), setPasswordPath, validSetBody, service.HeaderServiceProvider)
	wantCode(t, rec, http.StatusBadRequest, models.CodeServiceProviderHeaderRequired)
}

func TestSetPassword_ValidationErrors(t *testing.T) {
	cases := map[string]models.ResponseCode{
		`{"password":"New#Password1"}`:               models.CodePasswordTokenRequired,
		`{"token":"   ","password":"New#Password1"}`: models.CodePasswordTokenRequired,
		`{"token":"t"}`:                              models.CodeInvalidPassword,
		`{"token":"t","password":"short"}`:           models.CodeInvalidPassword,
		`not json`:                                   models.CodeInvalidRequestBody,
		`{"token":"t","password":"x","extra":1}`:     models.CodeInvalidRequestBody,
	}
	for body, want := range cases {
		t.Run(body, func(t *testing.T) {
			pw := &fakePasswords{}
			rec := postTo(t, newPasswordAPI(t, pw), setPasswordPath, uuid.NewString(), body)
			wantCode(t, rec, http.StatusBadRequest, want)
			if pw.setCalled {
				t.Fatal("an invalid request must not reach the service")
			}
		})
	}
}

func TestSetPassword_ErrorMapping(t *testing.T) {
	cases := []struct {
		err    error
		status int
		want   models.ResponseCode
	}{
		{models.NewAppError(models.CodeInvalidPasswordToken), http.StatusBadRequest, models.CodeInvalidPasswordToken},
		{errors.New("password: consuming: secret-internal-detail"), http.StatusInternalServerError, models.CodeInternal},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.want.Code), func(t *testing.T) {
			rec := postTo(t, newPasswordAPI(t, &fakePasswords{setErr: tc.err}), setPasswordPath, uuid.NewString(), validSetBody)
			wantCode(t, rec, tc.status, tc.want)
			if strings.Contains(rec.Body.String(), "secret-internal-detail") {
				t.Fatal("internal error text must not reach the client")
			}
		})
	}
}

func TestSetPassword_RateLimitedPerIP(t *testing.T) {
	pw := &fakePasswords{}
	api := newPasswordAPI(t, pw)
	for i := 0; i < service.DefaultRateLimits["set-password:ip"].Limit; i++ {
		postTo(t, api, setPasswordPath, uuid.NewString(), validSetBody)
	}
	pw.setCalled = false
	rec := postTo(t, api, setPasswordPath, uuid.NewString(), validSetBody)
	wantCode(t, rec, http.StatusTooManyRequests, models.CodeTooManyRequests)
	if pw.setCalled || rec.Header().Get("Retry-After") == "" {
		t.Fatal("over the IP limit: not served, Retry-After set")
	}
}

// ---- forget-password ------------------------------------------------------

const validForgetBody = `{"phone_number":"+923001234567"}`

func TestForgetPassword_Accepted(t *testing.T) {
	pw := &fakePasswords{}
	tenant := uuid.New()

	rec := postTo(t, newPasswordAPI(t, pw), forgetPasswordPath, tenant.String(), validForgetBody)

	wantCode(t, rec, http.StatusAccepted, models.CodeSuccess)
	if data := envelope(t, rec)["data"].(map[string]any); len(data) != 0 {
		t.Fatalf("outside development the answer carries nothing, got %v", data)
	}
	if !pw.forgetCalled || pw.gotForget.PhoneNumber != "+923001234567" || *pw.gotCtx.ServiceProviderID() != tenant {
		t.Fatalf("request not passed through: %+v", pw.gotForget)
	}
}

func TestForgetPassword_DevelopmentToken(t *testing.T) {
	tok := "dev-token"
	rec := postTo(t, newPasswordAPI(t, &fakePasswords{forgetRes: &service.ForgetPasswordResult{Token: &tok}}), forgetPasswordPath, uuid.NewString(), validForgetBody)
	wantCode(t, rec, http.StatusAccepted, models.CodeSuccess)
	if envelope(t, rec)["data"].(map[string]any)["password_token"] != "dev-token" {
		t.Fatalf("development returns the token, got %s", rec.Body)
	}
}

func TestForgetPassword_NormalizesPhoneAndNeedsNoDevice(t *testing.T) {
	pw := &fakePasswords{}
	rec := postWithout(t, newPasswordAPI(t, pw), forgetPasswordPath, `{"phone_number":" 0092 300-123 4567 "}`,
		service.HeaderDeviceID, service.HeaderDeviceType)
	wantCode(t, rec, http.StatusAccepted, models.CodeSuccess)
	if pw.gotForget.PhoneNumber != "+923001234567" {
		t.Fatalf("phone not normalised: %q", pw.gotForget.PhoneNumber)
	}
}

func TestForgetPassword_ValidationErrors(t *testing.T) {
	cases := map[string]models.ResponseCode{
		`{}`:                             models.CodePhoneNumberRequired,
		`{"phone_number":"03001234567"}`: models.CodePhoneNumberInvalid,
		`{"phone":"+923001234567"}`:      models.CodeInvalidRequestBody,
		`nope`:                           models.CodeInvalidRequestBody,
	}
	for body, want := range cases {
		t.Run(body, func(t *testing.T) {
			pw := &fakePasswords{}
			rec := postTo(t, newPasswordAPI(t, pw), forgetPasswordPath, uuid.NewString(), body)
			wantCode(t, rec, http.StatusBadRequest, want)
			if pw.forgetCalled {
				t.Fatal("an invalid request must not reach the service")
			}
		})
	}
}

func TestForgetPassword_ErrorMapping(t *testing.T) {
	cases := []struct {
		err        error
		status     int
		want       models.ResponseCode
		retryAfter bool
	}{
		{models.NewAppError(models.CodeOTPResendCooldown).WithRetryAfter(time.Minute), http.StatusTooManyRequests, models.CodeOTPResendCooldown, true},
		{models.NewAppError(models.CodeOTPHourlyLimit).WithRetryAfter(time.Hour), http.StatusTooManyRequests, models.CodeOTPHourlyLimit, true},
		{models.NewAppError(models.CodeServiceProviderNotFound), http.StatusNotFound, models.CodeServiceProviderNotFound, false},
		{errors.New("password: issuing token: secret-internal-detail"), http.StatusInternalServerError, models.CodeInternal, false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.want.Code), func(t *testing.T) {
			rec := postTo(t, newPasswordAPI(t, &fakePasswords{forgetErr: tc.err}), forgetPasswordPath, uuid.NewString(), validForgetBody)
			wantCode(t, rec, tc.status, tc.want)
			if tc.retryAfter && rec.Header().Get("Retry-After") == "" {
				t.Fatal("a known wait must be sent as Retry-After")
			}
			if strings.Contains(rec.Body.String(), "secret-internal-detail") {
				t.Fatal("internal error text must not reach the client")
			}
		})
	}
}

func TestForgetPassword_RateLimitedPerIP(t *testing.T) {
	pw := &fakePasswords{}
	api := newPasswordAPI(t, pw)
	for i := 0; i < service.DefaultRateLimits["forget-password:ip"].Limit; i++ {
		postTo(t, api, forgetPasswordPath, uuid.NewString(), validForgetBody)
	}
	pw.forgetCalled = false
	rec := postTo(t, api, forgetPasswordPath, uuid.NewString(), validForgetBody)
	wantCode(t, rec, http.StatusTooManyRequests, models.CodeTooManyRequests)
	if pw.forgetCalled {
		t.Fatal("over the IP limit the service must not be called")
	}
}
