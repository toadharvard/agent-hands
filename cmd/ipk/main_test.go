package main

import "testing"

func TestExtractOTP(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"Yandex, Your confirmation code: 705-118., сейчас", "705118"},
		{"Log in to your Yandex account, 118606 - confirmation code for log in to toadharvard.", "118606"},
		{"Код: 482 910", "482910"},
		{"22:03 on 2026-12-08", ""},
	}
	for _, tc := range cases {
		if got := extractOTP(tc.in); got != tc.want {
			t.Fatalf("extractOTP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestExtractScreenOTPs(t *testing.T) {
	sc := iphScreen{
		Elements: []iphElement{
			{Label: "Yandex, Your confirmation code: 705-118."},
			{Label: "Yandex Go, 118606 - confirmation code"},
			{Label: "22:03"},
		},
	}
	got := extractScreenOTPs(sc, "yandex")
	if len(got) != 2 || got[0]["code"] != "705118" || got[1]["code"] != "118606" {
		t.Fatalf("unexpected results: %+v", got)
	}
}
