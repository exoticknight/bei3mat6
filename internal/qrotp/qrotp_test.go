package qrotp

import (
	"bytes"
	"image/png"
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
)

func TestQROTPAuthRoundTrip(t *testing.T) {
	cases := []r.TOTP{
		{Provider: "SyntheticBank", Account: "alice@example.invalid", Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30},
		{Provider: "Cloud:Service", Account: "bob+dev@example.invalid", Secret: "MFRGGZDFMZTWQ2LKNNWG23Q", Algorithm: "SHA256", Digits: 8, Period: 60},
	}
	for _, tc := range cases {
		uri, err := BuildOTPAuthURI(tc)
		if err != nil {
			t.Fatalf("BuildOTPAuthURI: %v", err)
		}
		img, err := EncodeQRImage(uri, 260)
		if err != nil {
			t.Fatalf("EncodeQRImage: %v", err)
		}
		var pngBuf bytes.Buffer
		if err := png.Encode(&pngBuf, img); err != nil {
			t.Fatalf("png.Encode: %v", err)
		}
		got, raw, err := DecodeOTPAuthFromImage(pngBuf.Bytes())
		if err != nil {
			t.Fatalf("DecodeOTPAuthFromImage(%s): %v (raw=%q)", uri, err, raw)
		}
		if got.Secret != tc.Secret || got.Algorithm != tc.Algorithm || got.Digits != tc.Digits || got.Period != tc.Period {
			t.Fatalf("roundtrip mismatch: got %+v, want %+v", got, tc)
		}
	}

	// Verify Reed-Solomon error correction recovers corrupted codewords (including non-last positions).
	// Construct a valid RS(26,16) codeword (nsym=10, generator roots alpha^0..alpha^9), corrupt 2 bytes, and correct.
	data := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01}
	gen := []byte{1}
	for i := 0; i < 10; i++ {
		next := make([]byte, len(gen)+1)
		for j, c := range gen {
			next[j] ^= c
			next[j+1] ^= gfMul(c, gfExp[i])
		}
		gen = next
	}
	cw := make([]byte, 26)
	copy(cw, data)
	for i := 0; i < 16; i++ {
		coef := cw[i]
		if coef != 0 {
			for j := 1; j < len(gen); j++ {
				cw[i+j] ^= gfMul(gen[j], coef)
			}
		}
	}
	copy(cw, data)
	expected := append([]byte(nil), cw...)
	cw[2] ^= 0x5A
	cw[11] ^= 0xC3
	if err := rsCorrect(cw, 10); err != nil {
		t.Fatalf("rsCorrect failed on 2-byte error: %v", err)
	}
	if !bytes.Equal(cw, expected) {
		t.Fatalf("rsCorrect mismatch: got %x, want %x", cw, expected)
	}

	// Verify uppercase OTPAUTH://TOTP/ scheme normalization.
	if got, err := ParseOTPAuthURI("OTPAUTH://TOTP/TEST:ALICE?secret=JBSWY3DPEHPK3PXP"); err != nil || got.Secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("uppercase otpauth failed: %+v err=%v", got, err)
	}
}
