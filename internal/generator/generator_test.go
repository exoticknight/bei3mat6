package generator

import (
	"strings"
	"testing"
)

func TestGeneratePasswordConstraints(t *testing.T) {
	opt := PasswordOptions{
		Length:           24,
		Lower:            true,
		Upper:            true,
		Digits:           true,
		Symbols:          true,
		MinLower:         4,
		MinUpper:         4,
		MinDigits:        4,
		MinSymbols:       4,
		ExcludeSimilar:   true,
		ExcludeAmbiguous: true,
	}
	seen := map[string]bool{}
	for iter := 0; iter < 10; iter++ {
		pw, err := GeneratePassword(opt)
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != 24 {
			t.Fatalf("len = %d, want 24", len(pw))
		}
		if strings.ContainsAny(pw, similarChars+ambiguousSymbols) {
			t.Fatalf("ambiguous char leaked: %q", pw)
		}
		var lc, uc, dc, sc int
		for i := 0; i < len(pw); i++ {
			c := pw[i]
			switch {
			case strings.IndexByte(lowerAll, c) >= 0:
				lc++
			case strings.IndexByte(upperAll, c) >= 0:
				uc++
			case strings.IndexByte(digitsAll, c) >= 0:
				dc++
			case strings.IndexByte(symbolsAll, c) >= 0:
				sc++
			default:
				t.Fatalf("unexpected char %q in %q", c, pw)
			}
		}
		if lc < 4 || uc < 4 || dc < 4 || sc < 4 {
			t.Fatalf("min counts violated in %q: l=%d u=%d d=%d s=%d", pw, lc, uc, dc, sc)
		}
		seen[pw] = true
	}
	if len(seen) < 9 {
		t.Fatal("password generator produced too few unique outputs")
	}

	if _, err := GeneratePassword(PasswordOptions{Length: 7, Lower: true}); err == nil {
		t.Fatal("expected error for length < 8")
	}
	if _, err := GeneratePassword(PasswordOptions{Length: 12}); err == nil {
		t.Fatal("expected error when no charset enabled")
	}
	if _, err := GeneratePassword(PasswordOptions{Length: 10, Lower: true, MinLower: 11}); err == nil {
		t.Fatal("expected error when min exceeds length")
	}
}

func TestIndependentPasswordFilters(t *testing.T) {
	for _, tc := range []struct {
		options  PasswordOptions
		excluded string
	}{
		{PasswordOptions{Length: 128, Lower: true, Digits: true, ExcludeSimilar: true}, similarChars},
		{PasswordOptions{Length: 128, Symbols: true, ExcludeAmbiguous: true}, ambiguousSymbols},
	} {
		value, err := GeneratePassword(tc.options)
		if err != nil || strings.ContainsAny(value, tc.excluded) {
			t.Fatal("password filter did not exclude its configured characters")
		}
	}
}

func TestGeneratePassphrase(t *testing.T) {
	p, err := GeneratePassphrase(PassphraseOptions{Words: 6, Separator: "-", Capitalize: true, IncludeNumber: true})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(p, "-")
	if len(parts) != 6 {
		t.Fatalf("got %d words in %q, want 6", len(parts), p)
	}
	hasDigit := false
	for _, w := range parts {
		if w[0] < 'A' || w[0] > 'Z' {
			t.Fatalf("word not capitalized: %q", w)
		}
		if strings.ContainsAny(w, "0123456789") {
			hasDigit = true
		}
	}
	if !hasDigit {
		t.Fatalf("expected number in passphrase %q", p)
	}
	if _, err := GeneratePassphrase(PassphraseOptions{Words: 2}); err == nil {
		t.Fatal("expected error for < 3 words")
	}
}

func TestGenerateUsernameModes(t *testing.T) {
	u1, err := GenerateUsername(UsernameOptions{Mode: "word_number", Separator: "."})
	if err != nil || !strings.Contains(u1, ".") {
		t.Fatalf("word_number failed: %q %v", u1, err)
	}
	u2, err := GenerateUsername(UsernameOptions{Mode: "plus_alias", BaseEmail: "alice@example.com"})
	if err != nil || !strings.HasPrefix(u2, "alice+") || !strings.HasSuffix(u2, "@example.com") {
		t.Fatalf("plus_alias failed: %q %v", u2, err)
	}
	if _, err := GenerateUsername(UsernameOptions{Mode: "plus_alias", BaseEmail: "not-an-email"}); err == nil {
		t.Fatal("expected invalid email error")
	}
	for _, bad := range []string{"a@.", "a@.com", "a@example.", "a@a..b"} {
		if _, err := GenerateUsername(UsernameOptions{Mode: "plus_alias", BaseEmail: bad}); err == nil {
			t.Fatalf("expected invalid email error for %q", bad)
		}
	}
	if _, err := GenerateUsername(UsernameOptions{Mode: "random_handle", Length: 0}); err == nil {
		t.Fatal("expected error for random_handle length 0")
	}
	u3, err := GenerateUsername(UsernameOptions{Mode: "random_handle", Length: 14})
	if err != nil || len(u3) != 14 {
		t.Fatalf("random_handle failed: %q %v", u3, err)
	}
}
