package models

import (
	"strings"
	"testing"
)

func sp(s string) *string { return &s }

// validRegister is a request that passes Validate; cases change one field.
func validRegister() InputUserRequest {
	return InputUserRequest{
		Token:       "tok",
		PhoneNumber: "+923001234567",
		Email:       "ali@example.com",
		Username:    sp("ali.khan"),
		FirstName:   sp("Ali"),
		LastName:    sp("Khan"),
	}
}

func wantCodeOrNil(t *testing.T, err error, want *ResponseCode) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("want valid, got %v", err)
		}
		return
	}
	appErr, ok := AsAppError(err)
	if !ok || appErr.Code != want.Code {
		t.Fatalf("want code %d, got %v", want.Code, err)
	}
}

func TestInputUserRequest_Validate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(r *InputUserRequest)
		want   *ResponseCode
	}{
		{"valid", func(*InputUserRequest) {}, nil},
		{"valid without optional profile url", func(r *InputUserRequest) { r.ProfileURL = nil }, nil},
		{"valid https profile url", func(r *InputUserRequest) { r.ProfileURL = sp("https://cdn.example.com/a.png") }, nil},
		{"valid 100-rune names", func(r *InputUserRequest) { r.FirstName = sp(strings.Repeat("é", 100)) }, nil},
		{"token missing", func(r *InputUserRequest) { r.Token = "" }, &CodeRegistrationTokenRequired},
		{"phone missing", func(r *InputUserRequest) { r.PhoneNumber = "" }, &CodePhoneNumberRequired},
		{"phone not E.164", func(r *InputUserRequest) { r.PhoneNumber = "03001234567" }, &CodePhoneNumberInvalid},
		{"email missing", func(r *InputUserRequest) { r.Email = "" }, &CodeInvalidEmail},
		{"email no domain", func(r *InputUserRequest) { r.Email = "ali@" }, &CodeInvalidEmail},
		{"email with display name", func(r *InputUserRequest) { r.Email = "Ali <ali@example.com>" }, &CodeInvalidEmail},
		{"email too long", func(r *InputUserRequest) { r.Email = strings.Repeat("a", 250) + "@x.co" }, &CodeInvalidEmail},
		{"username too short", func(r *InputUserRequest) { r.Username = sp("ab") }, &CodeInvalidUsername},
		{"username too long", func(r *InputUserRequest) { r.Username = sp(strings.Repeat("a", 51)) }, &CodeInvalidUsername},
		{"username bad char", func(r *InputUserRequest) { r.Username = sp("ali khan") }, &CodeInvalidUsername},
		{"username missing", func(r *InputUserRequest) { r.Username = nil }, &CodeUsernameRequired},
		{"first name too long", func(r *InputUserRequest) { r.FirstName = sp(strings.Repeat("a", 101)) }, &CodeInvalidFirstName},
		{"last name too long", func(r *InputUserRequest) { r.LastName = sp(strings.Repeat("a", 101)) }, &CodeInvalidLastName},
		{"first name missing", func(r *InputUserRequest) { r.FirstName = nil }, &CodeInvalidFirstName},
		{"last name missing", func(r *InputUserRequest) { r.LastName = nil }, &CodeInvalidLastName},
		{"profile url not a url", func(r *InputUserRequest) { r.ProfileURL = sp("not a url") }, &CodeInvalidProfileURL},
		{"profile url other scheme", func(r *InputUserRequest) { r.ProfileURL = sp("ftp://example.com/a.png") }, &CodeInvalidProfileURL},
		{"profile url no host", func(r *InputUserRequest) { r.ProfileURL = sp("https://") }, &CodeInvalidProfileURL},
		{"profile url too long", func(r *InputUserRequest) { r.ProfileURL = sp("https://e.com/" + strings.Repeat("a", 500)) }, &CodeInvalidProfileURL},
		{"profile url unparsable", func(r *InputUserRequest) { r.ProfileURL = sp("https://[::1") }, &CodeInvalidProfileURL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := validRegister()
			tc.mutate(&r)
			wantCodeOrNil(t, r.Validate(), tc.want)
		})
	}
}

func TestInputUserRequest_Normalize(t *testing.T) {
	r := InputUserRequest{
		Token:       "  tok \n",
		PhoneNumber: " 0092 300-123 4567 ",
		Email:       "  ali@example.com ",
		Username:    sp("  ali.khan  "),
		FirstName:   sp(" Ali "),
		LastName:    sp(" Khan "),
		ProfileURL:  sp("   "),
	}
	r.Normalize()

	if r.Token != "tok" || r.PhoneNumber != "+923001234567" || r.Email != "ali@example.com" {
		t.Fatalf("not normalised: %+v", r)
	}
	if *r.Username != "ali.khan" || *r.FirstName != "Ali" || *r.LastName != "Khan" {
		t.Fatalf("optional fields not trimmed: %q %q %q", *r.Username, *r.FirstName, *r.LastName)
	}
	if r.ProfileURL != nil {
		t.Fatalf("a blank optional field must become nil, got %q", *r.ProfileURL)
	}
}

func TestInputUserRequest_NormalizeGeneratesUsernameFromNames(t *testing.T) {
	r := InputUserRequest{FirstName: sp("Ali"), LastName: sp("Hassan")}
	r.Normalize()
	if r.Username == nil || !strings.HasPrefix(*r.Username, "ali_hassan_") {
		t.Fatalf("want generated username, got %v", r.Username)
	}

	other := InputUserRequest{FirstName: sp("Ali"), LastName: sp("Hassan")}
	other.Normalize()
	if *other.Username == *r.Username {
		t.Fatal("generated usernames must be unique")
	}
}

func TestInputUserRequest_NormalizeKeepsGivenUsername(t *testing.T) {
	r := InputUserRequest{Username: sp("chosen"), FirstName: sp("Ali"), LastName: sp("Khan")}
	r.Normalize()
	if *r.Username != "chosen" {
		t.Fatalf("a given username must be kept, got %q", *r.Username)
	}
}

func TestInputUserRequest_NormalizeNeedsBothNamesToGenerate(t *testing.T) {
	r := InputUserRequest{FirstName: sp("Ali")}
	r.Normalize()
	if r.Username != nil {
		t.Fatalf("no username without both names, got %q", *r.Username)
	}
}

func TestInputUserRequest_NewUser(t *testing.T) {
	r := validRegister()
	r.ProfileURL = sp("https://e.com/a.png")
	u := r.NewUser()

	if u.Email != r.Email || *u.PhoneNumber != r.PhoneNumber || u.Username != r.Username ||
		u.FirstName != r.FirstName || u.LastName != r.LastName || u.ProfileURL != r.ProfileURL {
		t.Fatalf("profile not mapped: %+v", u)
	}
	// The user gets its own copy of the phone.
	r.PhoneNumber = "+10000000000"
	if *u.PhoneNumber == r.PhoneNumber {
		t.Fatal("user phone must not alias the request")
	}
}
