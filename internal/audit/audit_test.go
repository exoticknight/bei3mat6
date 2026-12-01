package audit

import (
	"encoding/hex"
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
)

func TestAuditDetectsWeakReusedHTTPAndMissing2FA(t *testing.T) {
	id1 := f.ID{1}
	id2 := f.ID{2}
	id3 := f.ID{3}
	totpID := f.ID{9}
	totpHex := hex.EncodeToString(totpID[:])

	sess, err := NewSession(map[string]bool{totpHex: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	// Entry 1: weak + reused + HTTP + missing 2FA
	sess.Add(id1, r.Entry{
		ID:    hex.EncodeToString(id1[:]),
		Kind:  "login",
		Title: "Weak HTTP",
		Login: &r.Login{Username: "alice", Password: "password1234", URL: "http://legacy.example.invalid"},
	})
	// Entry 2: same password (reused), strong URL, linked TOTP
	sess.Add(id2, r.Entry{
		ID:    hex.EncodeToString(id2[:]),
		Kind:  "login",
		Title: "Reused With 2FA",
		Links: []string{totpHex},
		Login: &r.Login{Username: "bob", Password: "password1234", URL: "https://ok.example.invalid"},
	})
	// Entry 3: strong unique password, HTTPS, linked TOTP -> zero findings!
	sess.Add(id3, r.Entry{
		ID:    hex.EncodeToString(id3[:]),
		Kind:  "login",
		Title: "Healthy",
		Links: []string{totpHex},
		Login: &r.Login{Username: "carol", Password: "K9!mP2#vQ8@xL4&zR7", URL: "https://secure.example.invalid"},
	})
	// Trashed entry should be ignored
	id4 := f.ID{4}
	sess.Add(id4, r.Entry{
		ID:        hex.EncodeToString(id4[:]),
		Kind:      "login",
		Title:     "Trashed Weak",
		TrashedAt: 1000,
		Login:     &r.Login{Username: "dan", Password: "123", URL: "http://trash.example.invalid"},
	})

	findings := sess.Finalize()
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
	byID := map[f.ID]Finding{}
	for _, x := range findings {
		byID[x.ID] = x
	}
	f1 := byID[id1]
	want1 := FlagWeakPassword | FlagReusedPassword | FlagHTTPURL | FlagMissing2FA
	if f1.Flags != want1 || f1.ReuseGroup != 1 {
		t.Fatalf("entry1 got flags=%b group=%d, want flags=%b group=1", f1.Flags, f1.ReuseGroup, want1)
	}
	f2 := byID[id2]
	want2 := FlagWeakPassword | FlagReusedPassword
	if f2.Flags != want2 || f2.ReuseGroup != 1 {
		t.Fatalf("entry2 got flags=%b group=%d, want flags=%b group=1", f2.Flags, f2.ReuseGroup, want2)
	}
	if _, ok := byID[id3]; ok {
		t.Fatalf("healthy entry should not be flagged")
	}
	if _, ok := byID[id4]; ok {
		t.Fatalf("trashed entry should not be flagged")
	}
}
