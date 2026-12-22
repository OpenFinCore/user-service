package router

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ofc-user-service/models"
	"ofc-user-service/service"
)

// Route tests for POST /v1/users/register through the real middleware chain
// (AuthService on miniredis) and handler, with a fake registration service.

const registerPath = "/v1/users/register"

const validRegisterBody = `{"token":"reg-token","phone_number":"+923001234567","email":"ali@example.com","username":"ali.khan","first_name":"Ali","last_name":"Khan"}`

func registerOK() *fakeRegistration {
	return &fakeRegistration{registerRes: &models.RegisterUserResponse{UserID: uuid.MustParse("7d84d973-e592-4c7a-84f2-2c793db7391e")}}
}

func TestRegister_Created(t *testing.T) {
	reg := registerOK()
	tenant := uuid.New()

	rec := postTo(t, newTestAPI(t, reg), registerPath, tenant.String(), validRegisterBody)

	wantCode(t, rec, http.StatusCreated, models.CodeSuccess)
	data := envelope(t, rec)["data"].(map[string]any)
	if data["user_id"] != "7d84d973-e592-4c7a-84f2-2c793db7391e" {
		t.Fatalf("want user_id, got %v", data)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("register must not be cached")
	}
	if !reg.registerCalled || *reg.gotCtx.ServiceProviderID() != tenant || reg.gotCtx.DeviceMetaData().ClientDeviceID != "device-abc" {
		t.Fatal("tenant and device must reach the service on the context")
	}
	if reg.gotRegister.Request.Token != "reg-token" || reg.gotRegister.Request.Email != "ali@example.com" || reg.gotRegister.IPAddress == "" {
		t.Fatalf("request not passed through: %+v", reg.gotRegister)
	}
}

func TestRegister_NormalizesBeforeService(t *testing.T) {
	reg := registerOK()
	body := `{"token":"  reg-token ","phone_number":" 0092 300-123 4567 ","email":" ali@example.com ","first_name":" Ali ","last_name":" Khan "}`

	rec := postTo(t, newTestAPI(t, reg), registerPath, uuid.NewString(), body)

	wantCode(t, rec, http.StatusCreated, models.CodeSuccess)
	in := reg.gotRegister.Request
	if in.Token != "reg-token" || in.PhoneNumber != "+923001234567" || in.Email != "ali@example.com" || *in.FirstName != "Ali" {
		t.Fatalf("not normalised: %+v", in)
	}
	if in.Username == nil || !strings.HasPrefix(*in.Username, "ali_khan_") {
		t.Fatalf("a username is generated from the names when none is given, got %v", in.Username)
	}
}

func TestRegister_ValidationErrors(t *testing.T) {
	cases := map[string]models.ResponseCode{
		`{"phone_number":"+923001234567","email":"a@b.co","first_name":"A","last_name":"B"}`:                                     models.CodeRegistrationTokenRequired,
		`{"token":"t","email":"a@b.co","first_name":"A","last_name":"B"}`:                                                        models.CodePhoneNumberRequired,
		`{"token":"t","phone_number":"03001234567","email":"a@b.co","first_name":"A","last_name":"B"}`:                           models.CodePhoneNumberInvalid,
		`{"token":"t","phone_number":"+923001234567","email":"nope","first_name":"A","last_name":"B"}`:                           models.CodeInvalidEmail,
		`{"token":"t","phone_number":"+923001234567","email":"a@b.co","username":"a b","first_name":"A","last_name":"B"}`:        models.CodeInvalidUsername,
		`{"token":"t","phone_number":"+923001234567","email":"a@b.co","username":"ali"}`:                                         models.CodeInvalidFirstName,
		`{"token":"t","phone_number":"+923001234567","email":"a@b.co","first_name":"A","last_name":"B","profile_url":"ftp://x"}`: models.CodeInvalidProfileURL,
	}
	for body, want := range cases {
		t.Run(fmt.Sprint(want.Code), func(t *testing.T) {
			reg := registerOK()
			rec := postTo(t, newTestAPI(t, reg), registerPath, uuid.NewString(), body)
			wantCode(t, rec, http.StatusBadRequest, want)
			if reg.registerCalled {
				t.Fatal("an invalid request must not reach the service")
			}
		})
	}
}

func TestRegister_BadBodies(t *testing.T) {
	for _, body := range []string{``, `not json`, `{"token":"t","password":"x"}`, `[]`} {
		rec := postTo(t, newTestAPI(t, registerOK()), registerPath, uuid.NewString(), body)
		wantCode(t, rec, http.StatusBadRequest, models.CodeInvalidRequestBody)
	}
}

func TestRegister_RequiresTenantAndDevice(t *testing.T) {
	rec := postTo(t, newTestAPI(t, registerOK()), registerPath, "", validRegisterBody)
	wantCode(t, rec, http.StatusBadRequest, models.CodeServiceProviderHeaderRequired)

	noDevice := postWithout(t, newTestAPI(t, registerOK()), registerPath, validRegisterBody, service.HeaderDeviceID)
	wantCode(t, noDevice, http.StatusBadRequest, models.CodeDeviceIDHeaderRequired)
}

func TestRegister_ErrorMapping(t *testing.T) {
	cases := []struct {
		err    error
		status int
		want   models.ResponseCode
	}{
		{models.NewAppError(models.CodeInvalidRegistrationToken), http.StatusBadRequest, models.CodeInvalidRegistrationToken},
		{models.NewAppError(models.CodePhoneAlreadyRegistered), http.StatusConflict, models.CodePhoneAlreadyRegistered},
		{models.NewAppError(models.CodeEmailAlreadyRegistered), http.StatusConflict, models.CodeEmailAlreadyRegistered},
		{models.NewAppError(models.CodeUsernameTaken), http.StatusConflict, models.CodeUsernameTaken},
		{models.NewAppError(models.CodeServiceProviderNotFound), http.StatusNotFound, models.CodeServiceProviderNotFound},
		{models.NewAppError(models.CodeInvalidCountryCode), http.StatusBadRequest, models.CodeInvalidCountryCode},
		{errors.New("registration: tenant has no active CUSTOMER role: secret-internal-detail"), http.StatusInternalServerError, models.CodeInternal},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.want.Code), func(t *testing.T) {
			rec := postTo(t, newTestAPI(t, &fakeRegistration{registerErr: tc.err}), registerPath, uuid.NewString(), validRegisterBody)
			wantCode(t, rec, tc.status, tc.want)
			if strings.Contains(rec.Body.String(), "secret-internal-detail") {
				t.Fatal("internal error text must not reach the client")
			}
		})
	}
}

func TestRegister_RateLimitedPerDevice(t *testing.T) {
	reg := registerOK()
	api, tenant := newTestAPI(t, reg), uuid.NewString()
	for i := 0; i < service.DefaultRateLimits["register:device"].Limit; i++ {
		if rec := postTo(t, api, registerPath, tenant, validRegisterBody); rec.Code != http.StatusCreated {
			t.Fatalf("request %d: want 201, got %d %s", i+1, rec.Code, rec.Body)
		}
	}
	reg.registerCalled = false
	rec := postTo(t, api, registerPath, tenant, validRegisterBody)
	wantCode(t, rec, http.StatusTooManyRequests, models.CodeTooManyRequests)
	if reg.registerCalled {
		t.Fatal("an over-limit request must not reach the service")
	}
}
