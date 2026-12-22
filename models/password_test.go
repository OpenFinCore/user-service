package models

import (
	"strings"
	"testing"
)

func TestSetPasswordRequest_Validate(t *testing.T) {
	cases := []struct {
		name, token, password string
		want                  *ResponseCode
	}{
		{"valid", "tok", "Password@123", nil},
		{"valid min length", "tok", strings.Repeat("a", MinPasswordLength), nil},
		{"valid max length", "tok", strings.Repeat("a", MaxPasswordLength), nil},
		{"spaces inside are allowed", "tok", "correct horse battery", nil},
		{"token trimmed then required", "   ", "Password@123", &CodePasswordTokenRequired},
		{"token missing", "", "Password@123", &CodePasswordTokenRequired},
		{"password missing", "tok", "", &CodeInvalidPassword},
		{"too short", "tok", strings.Repeat("a", MinPasswordLength-1), &CodeInvalidPassword},
		{"too long", "tok", strings.Repeat("a", MaxPasswordLength+1), &CodeInvalidPassword},
		{"only spaces", "tok", "          ", &CodeInvalidPassword},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := SetPasswordRequest{Token: tc.token, Password: tc.password}
			wantCodeOrNil(t, r.Validate(), tc.want)
		})
	}
}

func TestSetPasswordRequest_TrimsTokenNotPassword(t *testing.T) {
	r := SetPasswordRequest{Token: "  tok  ", Password: " Password@123 "}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if r.Token != "tok" || r.Password != " Password@123 " {
		t.Fatalf("token must be trimmed, password kept as typed: %q %q", r.Token, r.Password)
	}
}

func TestForgetPasswordRequest_Validate(t *testing.T) {
	cases := []struct {
		name, phone, normalized string
		want                    *ResponseCode
	}{
		{"valid", "+923001234567", "+923001234567", nil},
		{"formatting stripped", " 0092 300-123 (4567) ", "+923001234567", nil},
		{"missing", "", "", &CodePhoneNumberRequired},
		{"blank", "   ", "", &CodePhoneNumberRequired},
		{"national format", "03001234567", "03001234567", &CodePhoneNumberInvalid},
		{"letters", "+92abc", "+92abc", &CodePhoneNumberInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := ForgetPasswordRequest{PhoneNumber: tc.phone}
			wantCodeOrNil(t, r.Validate(), tc.want)
			if r.PhoneNumber != tc.normalized {
				t.Fatalf("normalised to %q, want %q", r.PhoneNumber, tc.normalized)
			}
		})
	}
}
