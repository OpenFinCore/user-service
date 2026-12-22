package utils

import (
	"strings"
	"testing"
	"time"
)

func TestSMSTexts(t *testing.T) {
	cases := map[string]string{
		"otp":   OtpSMSText("123456", 5*time.Minute),
		"set":   SetPasswordSMSText("TOKEN", "", 60*time.Minute),
		"reset": ResetPasswordSMSText("TOKEN", "", 60*time.Minute),
	}
	for name, text := range cases {
		if name == "otp" {
			if !strings.Contains(text, "123456") || !strings.Contains(text, "5 minutes") {
				t.Fatalf("otp text %q", text)
			}
			continue
		}
		if !strings.Contains(text, "TOKEN") || !strings.Contains(text, "60 minutes") {
			t.Fatalf("%s text %q", name, text)
		}
	}
}

func TestSMSTexts_ExpiryRoundsUpToAtLeastOneMinute(t *testing.T) {
	for name, text := range map[string]string{
		"otp":   OtpSMSText("1", 0),
		"set":   SetPasswordSMSText("t", "", 0),
		"reset": ResetPasswordSMSText("t", "", -time.Minute),
	} {
		if !strings.Contains(text, " 1 minutes") {
			t.Fatalf("%s: want 1 minute, got %q", name, text)
		}
	}
	if !strings.Contains(OtpSMSText("1", 61*time.Second), "2 minutes") {
		t.Fatal("partial minutes must round up")
	}
}

func TestPasswordLink(t *testing.T) {
	cases := []struct{ token, url, want string }{
		{"abc", "", "abc"},
		{"abc", "https://app.example.com/set", "https://app.example.com/set?token=abc"},
		{"abc", "https://app.example.com/set?lang=en", "https://app.example.com/set?lang=en&token=abc"},
		{"a+b", "https://x.co/p", "https://x.co/p?token=a%2Bb"},
	}
	for _, tc := range cases {
		if got := passwordLink(tc.token, tc.url); got != tc.want {
			t.Fatalf("passwordLink(%q, %q) = %q, want %q", tc.token, tc.url, got, tc.want)
		}
	}
	if !strings.Contains(SetPasswordSMSText("abc", "https://x.co/p", time.Hour), "https://x.co/p?token=abc") {
		t.Fatal("set-password SMS must carry the link")
	}
}

func TestNormalizeAndMaskPhone(t *testing.T) {
	if got := NormalizePhone(" 0092 (300) 123-45.67 "); got != "+923001234567" {
		t.Fatalf("NormalizePhone = %q", got)
	}
	if got := MaskPhone("+923001234567"); got != "+92******4567" {
		t.Fatalf("MaskPhone = %q", got)
	}
	if got := MaskPhone("+12345"); got != "****" {
		t.Fatalf("short phones fully masked, got %q", got)
	}
}

func TestIsValidPhoneNumberFormat(t *testing.T) {
	for phone, want := range map[string]bool{
		"+923001234567":     true,
		"+12345678":         true,
		"":                  false,
		"03001234567":       false,
		"+0123456789":       false,
		"+1234567":          false,
		"+1234567890123456": false,
	} {
		if got := IsValidPhoneNumberFormat(phone); got != want {
			t.Fatalf("IsValidPhoneNumberFormat(%q) = %v, want %v", phone, got, want)
		}
	}
}

func TestIPHelpers(t *testing.T) {
	if ip := ParseIP("10.0.0.1"); ip == nil || ip.String() != "10.0.0.1" {
		t.Fatalf("ParseIP = %v", ip)
	}
	if ParseIP("nope") != nil {
		t.Fatal("ParseIP of garbage must be nil")
	}
	if s := IPString("fe80::1%eth0"); s == nil || *s != "fe80::1" {
		t.Fatalf("IPString must drop the zone, got %v", s)
	}
	if IPString("nope") != nil {
		t.Fatal("IPString of garbage must be nil")
	}
}

func TestStringHelpers(t *testing.T) {
	if OptionalString("") != nil || *OptionalString("a") != "a" {
		t.Fatal("OptionalString")
	}
	if Truncate("abcdef", 3) != "abc" || Truncate("ab", 3) != "ab" {
		t.Fatal("Truncate")
	}
}
