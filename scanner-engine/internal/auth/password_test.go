package auth

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	const password = "Skryx-Strong-Pass-2026"
	encoded, err := HashPassword(password)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	wantPrefix := "$" + passwordAlgorithm + "$v=19$m=65536,t=3,p=1$"
	if !strings.HasPrefix(encoded, wantPrefix) {
		t.Fatalf("unexpected hash format: %q", encoded)
	}
	if !VerifyPassword(encoded, password) {
		t.Fatal("verify returned false for correct password")
	}
	if VerifyPassword(encoded, password+"x") {
		t.Fatal("verify returned true for wrong password")
	}

	second, err := HashPassword(password)
	if err != nil {
		t.Fatalf("hash password again: %v", err)
	}
	if second == encoded {
		t.Fatal("two hashes of the same password must differ due to random salt")
	}
}

func TestVerifyPasswordRejectsMalformedHash(t *testing.T) {
	cases := []string{
		"",
		"plain-text",
		"pbkdf2-sha256$600000$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=1$not-base64$c2FsdA",
		"$argon2id$v=16$m=65536,t=3,p=1$c2FsdA$aGFzaA",
		"$argon2i$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=1048576,t=3,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=99,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA",
	}
	for _, encoded := range cases {
		if VerifyPassword(encoded, "Skryx-Strong-Pass-2026") {
			t.Fatalf("malformed hash accepted: %q", encoded)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	if err := ValidatePassword("short-pass1"); err == nil {
		t.Fatal("11 位密码应被拒绝")
	}
	if err := ValidatePassword(strings.Repeat("a", 12)); err != nil {
		t.Fatalf("12 位密码应通过: %v", err)
	}
	if err := ValidatePassword(strings.Repeat("a", 129)); err == nil {
		t.Fatal("超长密码应被拒绝")
	}
	if err := ValidatePassword(strings.Repeat(" ", 16)); err == nil {
		t.Fatal("全空白密码应被拒绝")
	}
}

func TestValidateUsername(t *testing.T) {
	valid := []string{"admin", "sec.admin", "ops_01", "a-b-c", "Adm1n"}
	for _, name := range valid {
		if err := ValidateUsername(name); err != nil {
			t.Fatalf("合法用户名被拒绝 %q: %v", name, err)
		}
	}
	invalid := []string{"", "ab", "-admin", "admin space", strings.Repeat("a", 33), "管理員"}
	for _, name := range invalid {
		if err := ValidateUsername(name); err == nil {
			t.Fatalf("非法用户名被接受 %q", name)
		}
	}
}
