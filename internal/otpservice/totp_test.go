package otpservice

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
)

func TestRFC6238AndStrictParameters(t *testing.T) {
	algorithms := []string{"SHA1", "SHA256", "SHA512"}
	secrets := []string{"12345678901234567890", "12345678901234567890123456789012", "1234567890123456789012345678901234567890123456789012345678901234"}
	for _, vector := range []struct {
		at    int64
		codes [3]string
	}{{59, [3]string{"94287082", "46119246", "90693936"}}, {1111111109, [3]string{"07081804", "68084774", "25091201"}}, {20000000000, [3]string{"65353130", "77737706", "47863826"}}} {
		for i, alg := range algorithms {
			v := r.TOTP{Secret: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(secrets[i])), Algorithm: alg, Digits: 8, Period: 30}
			code, left, err := Code(v, time.Unix(vector.at, 0))
			if err != nil || code != vector.codes[i] || left != 30-uint32(vector.at%30) {
				t.Fatalf("%s/%d: %s %d %v", alg, vector.at, code, left, err)
			}
		}
	}
	v := r.TOTP{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 0}
	if _, _, err := Code(v, time.Now()); err == nil {
		t.Fatal("zero period silently defaulted")
	}
	for _, suffix := range []string{"&digits=", "&period=", "&algorithm=", "&digits=8;bad=1", "&digits=7", "&algorithm=MD5", "&period=0", "&period=4294967296", "&secret=SECOND"} {
		if _, err := Parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP"+suffix, "", ""); err == nil {
			t.Fatal("invalid URI accepted", suffix)
		}
	}
	for _, provider := range []string{"Example:Team", ""} {
		v = r.TOTP{Provider: provider, Account: "name:part@example.invalid", Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA512", Digits: 8, Period: 60}
		decoded, err := Parse(URI(v), "", "")
		if err != nil || decoded != v {
			t.Fatal("URI roundtrip", decoded, err)
		}
	}
	if _, err := Parse("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP", "", ""); err == nil {
		t.Fatal("HOTP accepted as TOTP")
	}
	if _, err := Parse(strings.Repeat("A", 4097), "", ""); err == nil {
		t.Fatal("oversized secret")
	}
}
