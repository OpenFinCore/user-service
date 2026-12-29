package models

import (
	"slices"
	"time"
	"unicode/utf8"

	"ofc-user-service/utils"
)

type LoginRequest struct {
	PhoneNumber  string `json:"phone_number"`
	Password     string `json:"password,omitempty"`
	PasswordType string `json:"password_type"`
}

// PasswordType lists the accepted login methods.
var PasswordType = []string{PasswordTypePassword, PasswordTypeBiometric}

func (r *LoginRequest) IsValidPasswordType() bool {
	return slices.Contains(PasswordType, r.PasswordType)
}
func (r *LoginRequest) Validate() error {
	if r.PhoneNumber == "" {
		return NewAppError(CodePhoneNumberRequired)
	}
	r.PhoneNumber = utils.NormalizePhone(r.PhoneNumber)
	if !utils.IsValidPhoneNumberFormat(r.PhoneNumber) {
		return NewAppError(CodePhoneNumberInvalid)
	}
	if !r.IsValidPasswordType() {
		return NewAppError(CodeInvalidPasswordType)
	}

	switch r.PasswordType {
	case PasswordTypePassword:
		if r.Password == "" {
			return NewAppError(CodePasswordRequired)
		}
		if utf8.RuneCountInString(r.Password) > MaxPasswordLength {
			return NewAppError(CodeInvalidPassword)
		}
	case PasswordTypeBiometric:
		r.Password = ""
	}
	return nil
}

type LoginResponse struct {
	Tokens    *LoginTokens    `json:"tokens,omitempty"`
	Challenge *LoginChallenge `json:"challenge,omitempty"`
}

type LoginTokens struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
}
type LoginChallenge struct {
	ChallengeID string    `json:"challenge_id"`
	Nonce       string    `json:"nonce"`
	ExpiresAt   time.Time `json:"expires_at"`
	ExpiresIn   int64     `json:"expires_in"`
}
