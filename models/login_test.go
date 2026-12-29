package models

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLoginRequest_Validate(t *testing.T) {
	cases := []struct {
		name, phone, password, typ string
		want                       *ResponseCode
	}{
		{"password ok", "+923001234567", "Password@123", PasswordTypePassword, nil},
		{"password max length", "+923001234567", strings.Repeat("a", MaxPasswordLength), PasswordTypePassword, nil},
		{"multibyte password at max runes", "+923001234567", strings.Repeat("é", MaxPasswordLength), PasswordTypePassword, nil},
		{"short password allowed (policy is for set-password)", "+923001234567", "x", PasswordTypePassword, nil},
		{"biometric without password", "+923001234567", "", PasswordTypeBiometric, nil},
		{"phone formatting normalised first", " +92 300-123 4567 ", "Password@123", PasswordTypePassword, nil},
		{"00 prefix normalised", "00923001234567", "Password@123", PasswordTypePassword, nil},
		{"phone missing", "", "Password@123", PasswordTypePassword, &CodePhoneNumberRequired},
		{"phone not E.164", "03001234567", "Password@123", PasswordTypePassword, &CodePhoneNumberInvalid},
		{"phone letters", "+92300abc4567", "Password@123", PasswordTypePassword, &CodePhoneNumberInvalid},
		{"phone non-ASCII digits", "+٩٢٣٠٠١٢٣٤٥٦٧", "Password@123", PasswordTypePassword, &CodePhoneNumberInvalid},
		{"type missing", "+923001234567", "Password@123", "", &CodeInvalidPasswordType},
		{"type unknown", "+923001234567", "Password@123", "PIN", &CodeInvalidPasswordType},
		{"type is case sensitive", "+923001234567", "Password@123", "password", &CodeInvalidPasswordType},
		{"password missing", "+923001234567", "", PasswordTypePassword, &CodePasswordRequired},
		{"password too long", "+923001234567", strings.Repeat("a", MaxPasswordLength+1), PasswordTypePassword, &CodeInvalidPassword},
		{"multibyte password too long", "+923001234567", strings.Repeat("é", MaxPasswordLength+1), PasswordTypePassword, &CodeInvalidPassword},
		{"phone checked before type", "bad", "", "PIN", &CodePhoneNumberInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := LoginRequest{PhoneNumber: tc.phone, Password: tc.password, PasswordType: tc.typ}
			wantCodeOrNil(t, r.Validate(), tc.want)
		})
	}
}

func TestLoginRequest_NormalisesPhoneKeepsPassword(t *testing.T) {
	r := LoginRequest{PhoneNumber: " +92 300 1234567 ", Password: " Password@123 ", PasswordType: PasswordTypePassword}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.PhoneNumber != "+923001234567" || r.Password != " Password@123 " {
		t.Fatalf("phone must be normalised, password kept as typed: %q %q", r.PhoneNumber, r.Password)
	}
}

func TestLoginRequest_BiometricDropsPassword(t *testing.T) {
	r := LoginRequest{PhoneNumber: "+923001234567", Password: "ignored", PasswordType: PasswordTypeBiometric}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.Password != "" {
		t.Fatal("BIOMETRIC carries no secret in this step")
	}
}

func TestLoginRequest_IsValidPasswordType(t *testing.T) {
	for _, typ := range PasswordType {
		if !(&LoginRequest{PasswordType: typ}).IsValidPasswordType() {
			t.Errorf("%q must be valid", typ)
		}
	}
	if (&LoginRequest{PasswordType: "OTP"}).IsValidPasswordType() {
		t.Error("OTP is not a login method")
	}
}

func TestLoginResponse_JSON(t *testing.T) {
	b, err := json.Marshal(LoginResponse{Tokens: &LoginTokens{AccessToken: "a", TokenType: "Bearer", ExpiresIn: 900, RefreshToken: "r", RefreshExpiresIn: 60}})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"tokens":{"access_token":"a","token_type":"Bearer","expires_in":900,"refresh_token":"r","refresh_expires_in":60}}`
	if string(b) != want {
		t.Fatalf("got %s\nwant %s", b, want)
	}
}
