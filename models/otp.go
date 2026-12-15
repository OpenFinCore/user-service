package models

import (
	"strings"
	"time"

	"ofc-user-service/utils"
)

type RequestOTPRequest struct {
	PhoneNumber string `json:"phone_number" binding:"required"`
}

func (s *RequestOTPRequest) ValidatePhone() error {
	switch {
	case s.PhoneNumber == "":
		return NewAppError(CodePhoneNumberRequired)
	case !utils.IsValidPhoneNumberFormat(s.PhoneNumber):
		return NewAppError(CodePhoneNumberInvalid)
	}
	return nil
}

type ConfirmOTPRequest struct {
	RequestOTPRequest
	OTP string `json:"otp"`
}

func (r *ConfirmOTPRequest) Validate(otpLen int) error {
	if err := r.ValidatePhone(); err != nil {
		return err
	}
	switch {
	case r.OTP == "":
		return NewAppError(CodeOtpRequired)
	case len(r.OTP) != otpLen || strings.Trim(r.OTP, "0123456789") != "":
		return NewAppError(CodeOtpInvalid)
	}
	return nil
}

type RequestOTPResponse struct {
	ExpiresAt          time.Time `json:"expires_at"`
	ResendAfterSeconds int       `json:"resend_after_seconds"`
	// OTP is present only in the development stage.
	OTP *string `json:"otp,omitempty"`
}

type ConfirmOTPResponse struct {
	RegistrationToken string    `json:"token"`
	ExpiresAt         time.Time `json:"expires_at"`
}
