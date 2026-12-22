package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	c "ofc-user-service/context"
	"ofc-user-service/models"
)

// Unit tests for RegistrationService.ConfirmRegistration. Collaborators are
// fakes (registration_service_test.go); fakeStore counts commits and
// rollbacks so each test can assert the transaction outcome.

const confirmPhone = "+923001234567"

// newConfirmHarness has a pending device for testDevice and, unless the test
// changes it, a Verify that succeeds.
func newConfirmHarness() (*registrationHarness, *models.Device) {
	h := newRegistrationHarness(devConfig())
	device := &models.Device{ID: uuid.New(), ServiceProviderID: h.tenant, ClientDeviceID: testDevice.ClientDeviceID}
	h.devices.pending = device
	h.otps.verifyRes = &VerifiedOTP{Token: "tok", ExpiresAt: time.Now().Add(15 * time.Minute)}
	return h, device
}

func confirmInput() ConfirmOtpInput {
	return ConfirmOtpInput{PhoneNumber: confirmPhone, OTP: "123456", IPAddress: "10.0.0.1", UserAgent: "test-agent"}
}

func wantTx(t *testing.T, h *registrationHarness, commits, rollbacks int) {
	t.Helper()
	if h.store.commits != commits || h.store.rollbacks != rollbacks {
		t.Fatalf("want commits=%d rollbacks=%d, got commits=%d rollbacks=%d", commits, rollbacks, h.store.commits, h.store.rollbacks)
	}
}

func wantInternal(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("want an internal error, got nil")
	}
	if _, isApp := models.AsAppError(err); isApp {
		t.Fatalf("want an internal (non-AppError) error, got %v", err)
	}
}

func TestConfirmRegistration_Success(t *testing.T) {
	h, _ := newConfirmHarness()

	res, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())
	if err != nil {
		t.Fatal(err)
	}
	if res.RegistrationToken != "tok" || !res.ExpiresAt.Equal(h.otps.verifyRes.ExpiresAt) {
		t.Fatalf("unexpected result %+v", res)
	}
	wantTx(t, h, 1, 0)
	if len(h.otps.revokedTokens) != 0 {
		t.Fatal("a delivered token must not be revoked")
	}
	if len(h.devices.lookedUp) != 1 || h.devices.lookedUp[0] != testDevice.ClientDeviceID {
		t.Fatalf("device must be looked up by the X-Device-ID value, got %v", h.devices.lookedUp)
	}
}

func TestConfirmRegistration_VerifiesAgainstServerDeviceID(t *testing.T) {
	h, device := newConfirmHarness()

	if _, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput()); err != nil {
		t.Fatal(err)
	}
	if len(h.otps.verifyCalls) != 1 {
		t.Fatalf("want one Verify call, got %d", len(h.otps.verifyCalls))
	}
	got := h.otps.verifyCalls[0]
	want := verifyCall{purpose: OTPPurposeRegistration, recipient: confirmPhone, code: "123456", spID: h.tenant, deviceID: device.ID}
	if got != want {
		t.Fatalf("Verify called with %+v, want %+v (the code is held against devices.id, not the client id)", got, want)
	}
}

func TestConfirmRegistration_SuccessAudit(t *testing.T) {
	h, device := newConfirmHarness()

	if _, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput()); err != nil {
		t.Fatal(err)
	}
	if len(h.audit.entries) != 1 {
		t.Fatalf("want one audit entry, got %+v", h.audit.entries)
	}
	ev := h.audit.entries[0]
	if ev.Action != "registration.otp_verified" || ev.ResourceType != "device" || ev.ResourceID == nil || *ev.ResourceID != device.ID {
		t.Fatalf("unexpected audit event %+v", ev)
	}
	if ev.IPAddress != "10.0.0.1" || ev.UserAgent != "test-agent" {
		t.Fatalf("audit must carry the caller's ip and user agent, got %+v", ev)
	}
	if ev.Payload["phone_number"] != "+92******4567" || ev.Payload["client_device_id"] != testDevice.ClientDeviceID {
		t.Fatalf("unexpected payload %v", ev.Payload)
	}
	if _, ok := ev.Payload["reason"]; ok {
		t.Fatal("a successful attempt has no reason")
	}
	if p := fmt.Sprint(ev.Payload); strings.Contains(p, "3001234567") || strings.Contains(p, "123456") {
		t.Fatalf("audit payload must not contain the phone or the code: %s", p)
	}
}

func TestConfirmRegistration_RequiresTenantAndDevice(t *testing.T) {
	h, _ := newConfirmHarness()
	base := c.NewContext(context.Background()).WithSession("test")

	_, err := h.svc.ConfirmRegistration(base.WithDeviceMetaData(testDevice), confirmInput())
	wantAppError(t, err, models.CodeServiceProviderHeaderRequired)

	_, err = h.svc.ConfirmRegistration(base.WithServiceProviderID(h.tenant), confirmInput())
	wantAppError(t, err, models.CodeDeviceIDHeaderRequired)

	if len(h.devices.lookedUp) != 0 || len(h.otps.verifyCalls) != 0 || h.store.commits+h.store.rollbacks != 0 {
		t.Fatal("a request without tenant/device must not touch the database or Redis")
	}
}

func TestConfirmRegistration_NoPendingDeviceLooksLikeWrongCode(t *testing.T) {
	for name, pending := range map[string]*models.Device{
		"no device at all":       nil,
		"other client device id": {ID: uuid.New(), ClientDeviceID: "someone-else"},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newConfirmHarness()
			h.devices.pending = pending

			_, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

			wantAppError(t, err, models.CodeInvalidOTP)
			wantTx(t, h, 0, 1)
			if len(h.otps.verifyCalls) != 0 {
				t.Fatal("no code may be checked without a pending device")
			}
			if len(h.audit.entries) != 0 {
				t.Fatal("an unknown device writes no audit row")
			}
		})
	}
}

func TestConfirmRegistration_DeviceLookupError(t *testing.T) {
	h, _ := newConfirmHarness()
	h.devices.getErr = errors.New("db down")

	_, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

	wantInternal(t, err)
	if !strings.Contains(err.Error(), "registration: loading device") || !strings.Contains(err.Error(), "db down") {
		t.Fatalf("error must be wrapped with context, got %v", err)
	}
	wantTx(t, h, 0, 1)
	if len(h.otps.verifyCalls) != 0 || len(h.audit.entries) != 0 {
		t.Fatal("nothing may happen after a failed device lookup")
	}
}

func TestConfirmRegistration_RejectedCodeIsAuditedAndCommitted(t *testing.T) {
	for _, rc := range []models.ResponseCode{models.CodeInvalidOTP, models.CodeTooManyFailedOTPAttempts} {
		t.Run(fmt.Sprint(rc.Code), func(t *testing.T) {
			h, device := newConfirmHarness()
			h.otps.verifyRes, h.otps.verifyErr = nil, models.NewAppError(rc)

			res, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

			wantAppError(t, err, rc)
			if res != nil {
				t.Fatal("a rejected attempt returns no result")
			}
			wantTx(t, h, 1, 0) // the failed-attempt audit row must be kept
			if len(h.audit.entries) != 1 {
				t.Fatalf("want one audit entry, got %+v", h.audit.entries)
			}
			ev := h.audit.entries[0]
			if ev.Action != "registration.otp_failed" || *ev.ResourceID != device.ID || ev.Payload["reason"] != rc.Code {
				t.Fatalf("unexpected audit event %+v", ev)
			}
			if ev.Payload["phone_number"] != "+92******4567" {
				t.Fatalf("phone must be masked, got %v", ev.Payload["phone_number"])
			}
			if len(h.otps.revokedTokens) != 0 {
				t.Fatal("nothing to revoke on a rejected code")
			}
		})
	}
}

func TestConfirmRegistration_RejectedCodeStillAnsweredWhenAuditFails(t *testing.T) {
	h, _ := newConfirmHarness()
	h.otps.verifyRes, h.otps.verifyErr = nil, models.NewAppError(models.CodeInvalidOTP)
	h.audit.err = errors.New("audit down")

	_, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

	wantAppError(t, err, models.CodeInvalidOTP) // not a 500
	wantTx(t, h, 0, 1)
}

func TestConfirmRegistration_RejectedCodeStillAnsweredWhenCommitFails(t *testing.T) {
	h, _ := newConfirmHarness()
	h.otps.verifyRes, h.otps.verifyErr = nil, models.NewAppError(models.CodeTooManyFailedOTPAttempts)
	h.store.commitErr = errors.New("commit failed")

	_, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

	wantAppError(t, err, models.CodeTooManyFailedOTPAttempts)
}

func TestConfirmRegistration_WrappedAppErrorFromVerifyIsRecognised(t *testing.T) {
	h, _ := newConfirmHarness()
	h.otps.verifyRes, h.otps.verifyErr = nil, fmt.Errorf("wrapped: %w", models.NewAppError(models.CodeInvalidOTP))

	_, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

	wantAppError(t, err, models.CodeInvalidOTP)
	if len(h.audit.entries) != 1 || h.audit.entries[0].Action != "registration.otp_failed" {
		t.Fatalf("want an otp_failed audit row, got %+v", h.audit.entries)
	}
}

func TestConfirmRegistration_VerifyInternalError(t *testing.T) {
	h, _ := newConfirmHarness()
	h.otps.verifyRes, h.otps.verifyErr = nil, errors.New("redis down")

	_, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

	wantInternal(t, err)
	wantTx(t, h, 0, 1)
	if len(h.audit.entries) != 0 || len(h.otps.revokedTokens) != 0 {
		t.Fatal("an infrastructure failure writes no audit row and has no token to revoke")
	}
}

func TestConfirmRegistration_SuccessAuditFailureRevokesToken(t *testing.T) {
	h, _ := newConfirmHarness()
	h.audit.err = errors.New("audit down")

	res, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

	wantInternal(t, err)
	if res != nil {
		t.Fatal("no token may be returned when the audit write fails")
	}
	if !strings.Contains(err.Error(), "registration: recording audit") {
		t.Fatalf("error must be wrapped with context, got %v", err)
	}
	if len(h.otps.revokedTokens) != 1 || h.otps.revokedTokens[0] != "tok" {
		t.Fatalf("token must be revoked, got %v", h.otps.revokedTokens)
	}
	wantTx(t, h, 0, 1)
}

func TestConfirmRegistration_SuccessCommitFailureRevokesToken(t *testing.T) {
	h, _ := newConfirmHarness()
	h.store.commitErr = errors.New("commit failed")

	res, err := h.svc.ConfirmRegistration(h.ctx(), confirmInput())

	wantInternal(t, err)
	if res != nil {
		t.Fatal("no token may be returned when the commit fails")
	}
	if len(h.otps.revokedTokens) != 1 || h.otps.revokedTokens[0] != "tok" {
		t.Fatalf("token must be revoked, got %v", h.otps.revokedTokens)
	}
}

func TestConfirmAuditEvent(t *testing.T) {
	device := &models.Device{ID: uuid.New(), ClientDeviceID: "dev-1"}
	in := ConfirmOtpInput{IPAddress: "1.2.3.4", UserAgent: "ua"}

	ok := confirmAuditEvent("registration.otp_verified", device, in, "+92******4567", 0)
	if _, has := ok.Payload["reason"]; has || len(ok.Payload) != 2 {
		t.Fatalf("success payload must hold only phone and client device id, got %v", ok.Payload)
	}
	failed := confirmAuditEvent("registration.otp_failed", device, in, "+92******4567", 2008)
	if failed.Payload["reason"] != 2008 || failed.IPAddress != "1.2.3.4" || failed.UserAgent != "ua" || *failed.ResourceID != device.ID {
		t.Fatalf("unexpected event %+v", failed)
	}
}
