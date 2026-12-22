package utils

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// normalizePhone strips the formatting characters people commonly type
// ("+92 300-123 (4567)") and converts a leading "00" to "+".
func NormalizePhone(phone string) string {
	phone = strings.TrimSpace(phone)
	phone = strings.NewReplacer(" ", "", "-", "", "(", "", ")", "", ".", "").Replace(phone)
	if strings.HasPrefix(phone, "00") {
		phone = "+" + phone[2:]
	}
	return phone
}

// maskPhone keeps the country prefix and last 4 digits: "+92******4567".
func MaskPhone(phone string) string {
	if len(phone) <= 7 {
		return "****"
	}
	return phone[:3] + strings.Repeat("*", len(phone)-7) + phone[len(phone)-4:]
}

func OtpSMSText(code string, validFor time.Duration) string {
	minutes := int(math.Ceil(validFor.Minutes()))
	if minutes < 1 {
		minutes = 1
	}
	return fmt.Sprintf("Your verification code is %s. It expires in %d minutes. Do not share it with anyone.", code, minutes)
}

func SetPasswordSMSText(token string, link string, validFor time.Duration) string {
	link = passwordLink(token, link)

	minutes := int(math.Ceil(validFor.Minutes()))
	if minutes < 1 {
		minutes = 1
	}
	return fmt.Sprintf("Welcome! Set your password here: %s . The link expires in %d minutes. Do not share it with anyone.", link, minutes)
}

func ResetPasswordSMSText(token string, link string, validFor time.Duration) string {
	link = passwordLink(token, link)

	minutes := int(math.Ceil(validFor.Minutes()))
	if minutes < 1 {
		minutes = 1
	}
	return fmt.Sprintf("Set a new password here: %s . The link expires in %d minutes. If you didn't ask for it, ignore this message.", link, minutes)
}

func passwordLink(token string, url string) string {
	if url == "" {
		return token
	}
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	return url + sep + "token=" + strings.ReplaceAll(token, "+", "%2B")
}

func ParseIP(s string) *net.IP {
	ip := net.ParseIP(s)
	if ip == nil {
		return nil
	}
	return &ip
}

func IPString(s string) *string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	v := addr.WithZone("").String()
	return &v
}

func OptionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func Truncate(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

// e164 matches an international phone number: "+", a non-zero country code
// digit, then 7-14 more digits (15 digits max in total).
var E164 = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)

func IsValidPhoneNumberFormat(phone string) bool {
	switch {
	case phone == "":
		return false
	case !E164.MatchString(phone):
		return false
	}
	return true
}
