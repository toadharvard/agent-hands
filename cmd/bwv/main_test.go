package main

import (
	"testing"
)

func TestExtractHostAndBaseDomain(t *testing.T) {
	cases := []struct {
		in   string
		host string
		base string
	}{
		{"https://st.yandex-team.ru/ISSUE-1?foo=bar", "st.yandex-team.ru", "yandex-team.ru"},
		{"github.com/login", "github.com", "github.com"},
		{"HTTPS://WWW.Example.COM:8443/a", "www.example.com", "example.com"},
		{"", "", ""},
	}
	for _, tc := range cases {
		h := extractHost(tc.in)
		if h != tc.host {
			t.Fatalf("extractHost(%q) = %q, want %q", tc.in, h, tc.host)
		}
		if b := baseDomain(h); b != tc.base {
			t.Fatalf("baseDomain(%q) = %q, want %q", h, b, tc.base)
		}
	}
}

func TestComputeTOTPValidBase32AndOtpauth(t *testing.T) {
	// Standard base32 test secret ("12345678901234567890")
	code1, ttl1, err := computeTOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	if err != nil {
		t.Fatalf("computeTOTP base32 failed: %v", err)
	}
	if len(code1) != 6 || ttl1 < 1 || ttl1 > 30 {
		t.Fatalf("unexpected code=%q ttl=%d", code1, ttl1)
	}
	code2, _, err := computeTOTP("otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=6&period=30")
	if err != nil {
		t.Fatalf("computeTOTP otpauth failed: %v", err)
	}
	if code1 != code2 {
		t.Fatalf("base32 code %q != otpauth code %q", code1, code2)
	}
}

func TestIsCardExpired(t *testing.T) {
	if !isCardExpired("11", "2023") {
		t.Fatal("expected 11/2023 to be expired")
	}
	if isCardExpired("12", "2099") {
		t.Fatal("expected 12/2099 not to be expired")
	}
}

func TestItemMetaOmitsSecrets(t *testing.T) {
	var it bwItem
	it.ID = "11111111-2222-3333-4444-555555555555"
	it.Type = 1
	it.Name = "Example"
	it.Login = &struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
		URIs     []struct {
			Match *int   `json:"match,omitempty"`
			URI   string `json:"uri"`
		} `json:"uris"`
	}{
		Username: "alice",
		Password: "super-secret-password",
		TOTP:     "JBSWY3DPEHPK3PXP",
	}
	meta := itemMeta(it)
	if _, hasPw := meta["password"]; hasPw {
		t.Fatal("itemMeta leaked password key")
	}
	if meta["has_totp"] != true {
		t.Fatal("expected has_totp=true")
	}
}
