package utils

import (
	"strings"
	"testing"
)

func TestHashPassword_RoundTrip(t *testing.T) {
	hash, err := HashPassword("Password@123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected PHC string %q", hash)
	}
	ok, err := VerifyPassword("Password@123", hash)
	if err != nil || !ok {
		t.Fatalf("right password must verify: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("password@123", hash)
	if err != nil || ok {
		t.Fatalf("wrong password must not verify: ok=%v err=%v", ok, err)
	}
}

func TestHashPassword_SaltedPerHash(t *testing.T) {
	a, _ := HashPassword("same")
	b, _ := HashPassword("same")
	if a == b {
		t.Fatal("two hashes of one password must differ (random salt)")
	}
}

func TestVerifyPassword_RejectsMalformedHashes(t *testing.T) {
	good, _ := HashPassword("x")
	parts := strings.Split(good, "$")
	cases := map[string]string{
		"empty (no password set)": "",
		"bcrypt":                  "$2a$10$abcdefghijklmnopqrstuu",
		"wrong field count":       "$argon2id$v=19$m=1,t=1,p=1$salt",
		"other version":           "$argon2id$v=16$" + parts[3] + "$" + parts[4] + "$" + parts[5],
		"bad version field":       "$argon2id$version$" + parts[3] + "$" + parts[4] + "$" + parts[5],
		"bad parameters":          "$argon2id$v=19$m=x,t=2,p=1$" + parts[4] + "$" + parts[5],
		"bad salt encoding":       "$argon2id$v=19$" + parts[3] + "$!!!$" + parts[5],
		"bad hash encoding":       "$argon2id$v=19$" + parts[3] + "$" + parts[4] + "$!!!",
	}
	for name, encoded := range cases {
		t.Run(name, func(t *testing.T) {
			ok, err := VerifyPassword("x", encoded)
			if ok || err == nil {
				t.Fatalf("want error, got ok=%v err=%v", ok, err)
			}
		})
	}
}
