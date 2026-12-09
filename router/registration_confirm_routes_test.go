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

	"github.com/google/uuid"

	"ofc-user-service/models"
	"ofc-user-service/service"
)

// Route tests for POST /v1/users/register-confirm: the real middleware
// chain (AuthService on miniredis) and handler, with a fake registration
// service.

const confirmPath = "/v1/users/register-confirm"

func confirm(t *testing.T, api http.Handler, tenant, body string) *httptest.ResponseRecorder {
	t.Helper()
	return postTo(t, api, confirmPath, tenant, body)
}

// confirmWith sends a confirm request with valid headers, letting the test
// change them first.
func confirmWith(t *testing.T, api http.Handler, body string, mutate func(r *http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, confirmPath, strings.NewReader(body))
	req.Header.Set(service.HeaderRequestID, uuid.NewString())
	req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set(service.HeaderServiceProvider, uuid.NewString())
	setDeviceHeaders(req)
	mutate(req)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	return rec
}

func confirmOK() *fakeRegistration {
	return &fakeRegistration{confirmRes: &service.ConfirmOtpResponse{
		RegistrationToken: "the-token",
		ExpiresAt:         time.Date(2026, 12, 9, 10, 15, 0, 0, time.UTC),
	}}
}

const validConfirmBody = `{"phone_number":"+923001234567","otp":"123456"}`

func TestRegisterConfirm_OK(t *testing.T) {
	reg := confirmOK()
	tenant := uuid.NewString()
	req := httptest.NewRequest(http.MethodPost, confirmPath, strings.NewReader(validConfirmBody))
	req.Header.Set(service.HeaderRequestID, "req-1")
	req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set(service.HeaderServiceProvider, tenant)
	req.Header.Set("User-Agent", "confirm-test/1.0")
	setDeviceHeaders(req)
	rec := httptest.NewRecorder()

	newTestAPI(t, reg).ServeHTTP(rec, req)

	wantCode(t, rec, http.StatusOK, models.CodeSuccess)
	data := envelope(t, rec)["data"].(map[string]any)
	if data["token"] != "the-token" || data["expires_at"] != "2026-12-09T10:15:00Z" || len(data) != 2 {
		t.Fatalf("unexpected data %v", data)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("a response carrying a token must not be cached")
	}
	in := reg.gotConfirm
	if in.PhoneNumber != "+923001234567" || in.OTP != "123456" || in.UserAgent != "confirm-test/1.0" || in.IPAddress == "" {
		t.Fatalf("unexpected service input %+v", in)
	}
	if sp := reg.gotCtx.ServiceProviderID(); sp == nil || sp.String() != tenant {
		t.Fatalf("tenant must reach the service on the context, got %v", sp)
	}
	if d := reg.gotCtx.DeviceMetaData(); d == nil || d.ClientDeviceID != "device-abc" || d.DeviceType != "MOBILE_ANDROID" {
		t.Fatalf("device must reach the service on the context, got %+v", d)
	}
	if reg.gotCtx.Session() != "req-1" {
		t.Fatalf("session must be the request id, got %q", reg.gotCtx.Session())
	}
}

func TestRegisterConfirm_NormalizesPhone(t *testing.T) {
	for _, phone := range []string{"+92 300-123 4567", "0092 300 1234567", " +92(300)1234567 "} {
		t.Run(phone, func(t *testing.T) {
			reg := confirmOK()
			rec := confirm(t, newTestAPI(t, reg), uuid.NewString(), fmt.Sprintf(`{"phone_number":%q,"otp":"123456"}`, phone))
			wantCode(t, rec, http.StatusOK, models.CodeSuccess)
			if reg.gotConfirm.PhoneNumber != "+923001234567" {
				t.Fatalf("phone reached the service as %q", reg.gotConfirm.PhoneNumber)
			}
		})
	}
}

func TestRegisterConfirm_InvalidOTP(t *testing.T) {
	cases := []struct {
		name string
		body string
		want models.ResponseCode
	}{
		{"missing", `{"phone_number":"+923001234567"}`, models.CodeOtpRequired},
		{"empty", `{"phone_number":"+923001234567","otp":""}`, models.CodeOtpRequired},
		{"too short", `{"phone_number":"+923001234567","otp":"12345"}`, models.CodeOtpInvalid},
		{"too long", `{"phone_number":"+923001234567","otp":"1234567"}`, models.CodeOtpInvalid},
		{"letters", `{"phone_number":"+923001234567","otp":"12345a"}`, models.CodeOtpInvalid},
		{"spaces", `{"phone_number":"+923001234567","otp":" 23456"}`, models.CodeOtpInvalid},
		{"sign", `{"phone_number":"+923001234567","otp":"-12345"}`, models.CodeOtpInvalid},
		{"non-ascii digits", `{"phone_number":"+923001234567","otp":"١٢٣٤٥٦"}`, models.CodeOtpInvalid},
		{"number not string", `{"phone_number":"+923001234567","otp":123456}`, models.CodeInvalidRequestBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := confirmOK()
			rec := confirm(t, newTestAPI(t, reg), uuid.NewString(), tc.body)
			wantCode(t, rec, http.StatusBadRequest, tc.want)
			if reg.confirmCalled {
				t.Fatal("an invalid request must not reach the service")
			}
		})
	}
}

func TestRegisterConfirm_InvalidPhone(t *testing.T) {
	cases := map[string]models.ResponseCode{
		`{"otp":"123456"}`:                              models.CodePhoneNumberRequired,
		`{"phone_number":"","otp":"123456"}`:            models.CodePhoneNumberRequired,
		`{"phone_number":"03001234567","otp":"123456"}`: models.CodePhoneNumberInvalid,
		`{"phone_number":"+92abc","otp":"123456"}`:      models.CodePhoneNumberInvalid,
	}
	for body, want := range cases {
		t.Run(body, func(t *testing.T) {
			reg := confirmOK()
			rec := confirm(t, newTestAPI(t, reg), uuid.NewString(), body)
			wantCode(t, rec, http.StatusBadRequest, want)
			if reg.confirmCalled {
				t.Fatal("an invalid request must not reach the service")
			}
		})
	}
}

func TestRegisterConfirm_BadBodies(t *testing.T) {
	cases := map[string]models.ResponseCode{
		"not json": models.CodeInvalidRequestBody,
		"":         models.CodeInvalidRequestBody,
		`[]`:       models.CodeInvalidRequestBody,
		`{"phone_number":"+923001234567","otp":"123456","extra":1}`:                    models.CodeInvalidRequestBody,
		validConfirmBody + validConfirmBody:                                            models.CodeInvalidRequestBody,
		`{"phone_number":"+923001234567","otp":"` + strings.Repeat("1", 17<<10) + `"}`: models.CodeRequestBodyTooLarge,
	}
	for body, want := range cases {
		name := body
		if len(name) > 40 {
			name = name[:40]
		}
		t.Run(name, func(t *testing.T) {
			reg := confirmOK()
			rec := confirm(t, newTestAPI(t, reg), uuid.NewString(), body)
			wantCode(t, rec, http.StatusBadRequest, want)
			if reg.confirmCalled {
				t.Fatal("a bad body must not reach the service")
			}
		})
	}
}

func TestRegisterConfirm_HeaderValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(r *http.Request)
		status int
		want   models.ResponseCode
	}{
		{"no request id", func(r *http.Request) { r.Header.Del(service.HeaderRequestID) }, 400, models.CodeRequestIDHeaderRequired},
		{"no timestamp", func(r *http.Request) { r.Header.Del(service.HeaderTimestamp) }, 400, models.CodeTimestampHeaderRequired},
		{"timestamp in ms", func(r *http.Request) {
			r.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().UnixMilli(), 10))
		}, 400, models.CodeTimestampOutOfWindow},
		{"no tenant", func(r *http.Request) { r.Header.Del(service.HeaderServiceProvider) }, 400, models.CodeServiceProviderHeaderRequired},
		{"bad tenant", func(r *http.Request) { r.Header.Set(service.HeaderServiceProvider, "nope") }, 400, models.CodeServiceProviderHeaderInvalid},
		{"no device id", func(r *http.Request) { r.Header.Del(service.HeaderDeviceID) }, 400, models.CodeDeviceIDHeaderRequired},
		{"device id too long", func(r *http.Request) { r.Header.Set(service.HeaderDeviceID, strings.Repeat("d", 129)) }, 400, models.CodeDeviceIDHeaderInvalid},
		{"no device type", func(r *http.Request) { r.Header.Del(service.HeaderDeviceType) }, 400, models.CodeDeviceTypeHeaderRequired},
		{"bad device type", func(r *http.Request) { r.Header.Set(service.HeaderDeviceType, "TOASTER") }, 400, models.CodeDeviceTypeHeaderInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg := confirmOK()
			rec := confirmWith(t, newTestAPI(t, reg), validConfirmBody, tc.mutate)
			wantCode(t, rec, tc.status, tc.want)
			if reg.confirmCalled {
				t.Fatal("a rejected request must not reach the service")
			}
		})
	}
}

func TestRegisterConfirm_DuplicateRequestRejected(t *testing.T) {
	reg := confirmOK()
	api := newTestAPI(t, reg)
	id, ts := uuid.NewString(), strconv.FormatInt(time.Now().Unix(), 10)
	same := func(r *http.Request) {
		r.Header.Set(service.HeaderRequestID, id)
		r.Header.Set(service.HeaderTimestamp, ts)
	}

	wantCode(t, confirmWith(t, api, validConfirmBody, same), http.StatusOK, models.CodeSuccess)
	reg.confirmCalled = false
	wantCode(t, confirmWith(t, api, validConfirmBody, same), http.StatusConflict, models.CodeDuplicateRequest)
	if reg.confirmCalled {
		t.Fatal("a replayed request must not reach the service")
	}
}

func TestRegisterConfirm_ErrorMapping(t *testing.T) {
	cases := []struct {
		err    error
		status int
		want   models.ResponseCode
	}{
		{models.NewAppError(models.CodeInvalidOTP), http.StatusBadRequest, models.CodeInvalidOTP},
		{models.NewAppError(models.CodeTooManyFailedOTPAttempts), http.StatusTooManyRequests, models.CodeTooManyFailedOTPAttempts},
		{models.NewAppError(models.CodeDeviceNotAllowed), http.StatusForbidden, models.CodeDeviceNotAllowed},
		{models.NewAppError(models.CodeServiceUnavailable), http.StatusServiceUnavailable, models.CodeServiceUnavailable},
		{errors.New("registration: loading device: pq: secret-internal-detail"), http.StatusInternalServerError, models.CodeInternal},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.want.Code), func(t *testing.T) {
			rec := confirm(t, newTestAPI(t, &fakeRegistration{confirmErr: tc.err}), uuid.NewString(), validConfirmBody)
			wantCode(t, rec, tc.status, tc.want)
			if envelope(t, rec)["data"] != nil {
				t.Fatal("an error response carries no data")
			}
			if strings.Contains(rec.Body.String(), "secret-internal-detail") {
				t.Fatal("internal error text must not reach the client")
			}
		})
	}
}

func TestRegisterConfirm_RateLimitedPerDevice(t *testing.T) {
	reg := confirmOK()
	api, tenant := newTestAPI(t, reg), uuid.NewString()
	limit := service.DefaultRateLimits["register-confirm:device"].Limit
	for i := 0; i < limit; i++ {
		if rec := confirm(t, api, tenant, validConfirmBody); rec.Code != http.StatusOK {
			t.Fatalf("request %d: want 200, got %d %s", i+1, rec.Code, rec.Body)
		}
	}

	reg.confirmCalled = false
	rec := confirm(t, api, tenant, validConfirmBody)
	wantCode(t, rec, http.StatusTooManyRequests, models.CodeTooManyRequests)
	if reg.confirmCalled || rec.Header().Get("Retry-After") == "" {
		t.Fatal("an over-limit request must not reach the service and must carry Retry-After")
	}

	// The limit is per tenant + device: another device is unaffected.
	other := confirmWith(t, api, validConfirmBody, func(r *http.Request) {
		r.Header.Set(service.HeaderServiceProvider, tenant)
		r.Header.Set(service.HeaderDeviceID, "another-device")
	})
	wantCode(t, other, http.StatusOK, models.CodeSuccess)
}

func TestRegisterConfirm_RateLimitSeparateFromRequestRoute(t *testing.T) {
	reg := confirmOK()
	reg.res = &service.RequestOTPResult{ExpiresAt: time.Now(), ResendAfter: time.Minute}
	api, tenant := newTestAPI(t, reg), uuid.NewString()

	for i := 0; i < service.DefaultRateLimits["register-confirm:device"].Limit; i++ {
		confirm(t, api, tenant, validConfirmBody)
	}
	// Exhausting confirm must not block requesting a new code.
	if rec := post(t, api, tenant, `{"phone_number":"+923001234567"}`); rec.Code != http.StatusCreated {
		t.Fatalf("register-request must have its own limit, got %d %s", rec.Code, rec.Body)
	}
}

func TestRegisterConfirm_OnlyPOST(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, confirmPath, nil)
	req.Header.Set(service.HeaderRequestID, uuid.NewString())
	req.Header.Set(service.HeaderTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
	rec := httptest.NewRecorder()
	reg := confirmOK()

	newTestAPI(t, reg).ServeHTTP(rec, req)

	if rec.Code == http.StatusOK || reg.confirmCalled {
		t.Fatalf("GET must not confirm, got %d", rec.Code)
	}
}
