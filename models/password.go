package models

import (
	"strings"

	"ofc-user-service/utils"
)

const (
	MinPasswordLength = 8
	MaxPasswordLength = 128
)

type SetPasswordRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

func (r *SetPasswordRequest) Validate() error {
	r.Token = strings.TrimSpace(r.Token)
	switch {
	case r.Token == "":
		return NewAppError(CodePasswordTokenRequired)
	case len(r.Password) < MinPasswordLength || len(r.Password) > MaxPasswordLength || strings.TrimSpace(r.Password) == "":
		return NewAppError(CodeInvalidPassword)
	}
	return nil
}

type ForgetPasswordRequest struct {
	PhoneNumber string `json:"phone_number"`
}

// Validate canonicalises the phone number, then checks it.
func (r *ForgetPasswordRequest) Validate() error {
	r.PhoneNumber = utils.NormalizePhone(r.PhoneNumber)
	switch {
	case r.PhoneNumber == "":
		return NewAppError(CodePhoneNumberRequired)
	case !utils.IsValidPhoneNumberFormat(r.PhoneNumber):
		return NewAppError(CodePhoneNumberInvalid)
	}
	return nil
}

type ForgetPasswordResponse struct {
	PasswordToken *string `json:"password_token,omitempty"`
}
