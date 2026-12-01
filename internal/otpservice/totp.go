// Package otpservice adapts the mature OTP library to the vault's strict model.
package otpservice

import (
	"encoding/base32"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func algorithm(name string) (otp.Algorithm, error) {
	switch name {
	case "SHA1":
		return otp.AlgorithmSHA1, nil
	case "SHA256":
		return otp.AlgorithmSHA256, nil
	case "SHA512":
		return otp.AlgorithmSHA512, nil
	}
	return 0, fmt.Errorf("unsupported OTP algorithm")
}
func Code(v r.TOTP, now time.Time) (string, uint32, error) {
	alg, err := algorithm(v.Algorithm)
	if err != nil || (v.Digits != 6 && v.Digits != 8) || v.Period < 1 || v.Period > 86400 || now.Unix() < 0 || len(v.Secret) == 0 || len(v.Secret) > 4096 {
		return "", 0, fmt.Errorf("invalid TOTP parameters")
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(v.Secret)
	if err != nil {
		return "", 0, fmt.Errorf("invalid Base32 OTP secret")
	}
	clear(raw)
	code, err := totp.GenerateCodeCustom(v.Secret, now, totp.ValidateOpts{Period: uint(v.Period), Digits: otp.Digits(v.Digits), Algorithm: alg})
	return code, v.Period - uint32(now.Unix()%int64(v.Period)), err
}

// Parse accepts an otpauth TOTP URI or a raw Base32 secret. HOTP/Steam and
// unknown query parameters are rejected rather than silently changing meaning.
func Parse(text, provider, account string) (r.TOTP, error) {
	v := r.TOTP{Provider: provider, Account: account, Algorithm: "SHA1", Digits: 6, Period: 30}
	if strings.HasPrefix(text, "otpauth://") {
		parsed, err := url.Parse(text)
		if err != nil || parsed.Host != "totp" || parsed.User != nil || parsed.Fragment != "" {
			return v, fmt.Errorf("only TOTP URIs supported")
		}
		query, err := url.ParseQuery(parsed.RawQuery)
		if err != nil {
			return v, err
		}
		for name, values := range query {
			if len(values) != 1 {
				return v, fmt.Errorf("duplicate OTP parameter")
			}
			switch name {
			case "secret", "issuer", "algorithm", "digits", "period":
			default:
				return v, fmt.Errorf("unsupported OTP parameter %s", name)
			}
		}
		key, err := otp.NewKeyFromURL(text)
		if err != nil {
			return v, err
		}
		v.Secret = key.Secret()
		v.Provider = key.Issuer()
		v.Account = key.AccountName()
		v.Algorithm = key.Algorithm().String()
		v.Digits = uint32(key.Digits())
		v.Period = uint32(key.Period())
		if raw, exists := query["algorithm"]; exists {
			value := raw[0]
			if _, err := algorithm(value); err != nil {
				return v, err
			}
			v.Algorithm = value
		}
		if raw, exists := query["digits"]; exists {
			value := raw[0]
			if value != "6" && value != "8" {
				return v, fmt.Errorf("unsupported OTP digits")
			}
			n, _ := strconv.ParseUint(value, 10, 32)
			v.Digits = uint32(n)
		}
		if raw, exists := query["period"]; exists {
			value := raw[0]
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil || n < 1 || n > 86400 {
				return v, fmt.Errorf("invalid OTP period")
			}
			v.Period = uint32(n)
		}
		if query.Has("issuer") {
			v.Provider = query.Get("issuer")
			label := strings.TrimPrefix(parsed.Path, "/")
			if v.Provider == "" {
				v.Account = label
			} else if strings.HasPrefix(label, v.Provider+":") {
				v.Account = strings.TrimPrefix(label, v.Provider+":")
			}
		}
	} else {
		v.Secret = text
	}
	v.Secret = strings.ToUpper(strings.TrimSpace(v.Secret))
	test := r.Entry{ID: "01000000000000000000000000000000", Kind: "totp", TOTP: &v}
	if _, err := r.Encode(test); err != nil {
		return v, err
	}
	return v, nil
}
func URI(v r.TOTP) string {
	q := url.Values{"secret": {v.Secret}, "issuer": {v.Provider}, "algorithm": {v.Algorithm}, "digits": {fmt.Sprint(v.Digits)}, "period": {fmt.Sprint(v.Period)}}
	label := v.Account
	if v.Provider != "" {
		label = v.Provider + ":" + label
	}
	return "otpauth://totp/" + url.PathEscape(label) + "?" + q.Encode()
}
