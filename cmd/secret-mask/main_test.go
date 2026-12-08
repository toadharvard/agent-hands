package main

import (
	"strings"
	"testing"
)

func TestSecretMaskRules(t *testing.T) {
	in := strings.Join([]string{
		"normal line",
		"ghp_1234567890abcdef1234567890abcdef1234",
		"sk-proj-abcdefghijklmnopqrstuvwxyz123456",
		"AKIAIOSFODNN7EXAMPLE",
		"Authorization: Bearer supersecrettoken12345",
		"https://example.com/cb#access_token=mysecret&state=ok",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
	}, "\n")

	out := in
	for _, r := range rules {
		out = r.re.ReplaceAllString(out, r.repl)
	}

	mustHide := []string{
		"ghp_1234567890abcdef1234567890abcdef1234",
		"sk-proj-abcdefghijklmnopqrstuvwxyz123456",
		"AKIAIOSFODNN7EXAMPLE",
		"supersecrettoken12345",
		"mysecret",
		"MIIEpAIBAAKCAQEA",
	}
	for _, s := range mustHide {
		if strings.Contains(out, s) {
			t.Fatalf("secret %q was not redacted in:\n%s", s, out)
		}
	}
	if !strings.Contains(out, "normal line") {
		t.Fatal("normal line was corrupted")
	}
}
