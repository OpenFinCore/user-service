package models

import "testing"

func TestConfirmOTPRequest_Validate(t *testing.T) {
	const phone = "+923001234567"
	cases := []struct {
		name   string
		phone  string
		otp    string
		otpLen int
		want   *ResponseCode // nil = valid
	}{
		{"valid 6 digits", phone, "123456", 6, nil},
		{"valid leading zeros", phone, "000001", 6, nil},
		{"valid 4-digit policy", phone, "1234", 4, nil},
		{"valid 8-digit policy", phone, "12345678", 8, nil},
		{"phone checked first", "", "", 6, &CodePhoneNumberRequired},
		{"phone not E.164", "03001234567", "123456", 6, &CodePhoneNumberInvalid},
		{"otp missing", phone, "", 6, &CodeOtpRequired},
		{"too short", phone, "12345", 6, &CodeOtpInvalid},
		{"too long", phone, "1234567", 6, &CodeOtpInvalid},
		{"letter", phone, "12a456", 6, &CodeOtpInvalid},
		{"space", phone, "12 456", 6, &CodeOtpInvalid},
		{"symbol", phone, "12345-", 6, &CodeOtpInvalid},
		{"length counts bytes, not runes", phone, "١٢٣", 6, &CodeOtpInvalid},
		{"non-ascii digits", phone, "١٢٣٤٥٦", 12, &CodeOtpInvalid},
		{"right length for another policy", phone, "123456", 4, &CodeOtpInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := ConfirmOTPRequest{RequestOTPRequest: RequestOTPRequest{PhoneNumber: tc.phone}, OTP: tc.otp}
			err := req.Validate(tc.otpLen)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				return
			}
			appErr, ok := AsAppError(err)
			if !ok || appErr.Code != tc.want.Code {
				t.Fatalf("want code %d, got %v", tc.want.Code, err)
			}
		})
	}
}
