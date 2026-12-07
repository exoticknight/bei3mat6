package main

import (
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
)

func TestExtractOTPAuthURI(t *testing.T) {
	const uri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"bare", uri, uri},
		{"surrounded-text", "请导入链接：" + uri + " 并确认。", uri},
		{"quoted-and-angled", `<"` + uri + `">`, uri},
		{"uppercase-scheme", "OTPAUTH://TOTP/GitHub:alice?secret=JBSWY3DPEHPK3PXP", "OTPAUTH://TOTP/GitHub:alice?secret=JBSWY3DPEHPK3PXP"},
		{"hotp-rejected", "otpauth://hotp/GitHub:alice?secret=JBSWY3DPEHPK3PXP", ""},
		{"no-uri", "https://example.com/2fa", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractOTPAuthURI(tc.in); got != tc.want {
				t.Fatalf("extractOTPAuthURI(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestDecodeClipboardOTPAuthPreviewsBeforeAdopt(t *testing.T) {
	e := &entry{
		Entry: r.Entry{
			ID:    "01000000000000000000000000000001",
			Kind:  "totp",
			Title: "GitHub 2FA",
			TOTP:  &r.TOTP{Provider: "OldProvider", Account: "old@example.com", Secret: "OLDSECRET", Algorithm: "SHA1", Digits: 6, Period: 30},
		},
		digits: "6",
		period: "30",
	}
	a := &application{
		sessionState: sessionState{ready: true, entries: []*entry{e}},
		editorState:  editorState{editing: true},
		navState:     navState{selected: e.ID},
	}

	const sample = "备份链接: otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8&period=60"
	a.decodeClipboardOTPAuthForTOTP(e, func() string { return sample })

	// Preview must be populated without mutating the entry yet.
	if a.qr.decoded == nil {
		t.Fatalf("expected decoded preview, got nil (err=%q)", a.qr.decodeErr)
	}
	if e.TOTP.Secret != "OLDSECRET" || e.TOTP.Provider != "OldProvider" {
		t.Fatalf("entry TOTP mutated before user confirmation: %+v", e.TOTP)
	}
	if a.qr.decoded.Provider != "GitHub" || a.qr.decoded.Account != "alice@example.com" || a.qr.decoded.Digits != 8 || a.qr.decoded.Period != 60 {
		t.Fatalf("unexpected decoded preview: %+v", a.qr.decoded)
	}

	// Explicit confirmation adopts the values and clears preview state.
	a.adoptTOTPQR(e)
	if a.qr.decoded != nil {
		t.Fatal("expected decoded preview to be cleared after adopt")
	}
	if e.TOTP.Provider != "GitHub" || e.TOTP.Account != "alice@example.com" || e.TOTP.Secret != "JBSWY3DPEHPK3PXP" || e.TOTP.Digits != 8 || e.TOTP.Period != 60 {
		t.Fatalf("unexpected adopted TOTP: %+v", e.TOTP)
	}
}
