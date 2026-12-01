package transfercodec

import (
	r "bei3mat6.mygo/internal/recordcodec"
	"bytes"
	"testing"
)

func TestCSVFormulaNeutralAndTypedRoundtrip(t *testing.T) {
	e := newEntry("login")
	e.Title = "=HYPERLINK(test)"
	e.Notes = "'original\n中文"
	e.Login = &r.Login{Username: "+formula", Password: "@unsafe", URL: "https://example.invalid"}
	encoded, err := writeCSV([]r.Entry{e})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte("'=HYPERLINK")) || !bytes.Contains(encoded, []byte("'+formula")) {
		t.Fatal("CSV formula not neutralized")
	}
	entries, err := readCSV(encoded)
	if err != nil || len(entries) != 1 {
		t.Fatal(err)
	}
	before, _ := r.Encode(e)
	after, _ := r.Encode(entries[0])
	if !bytes.Equal(before, after) {
		t.Fatal("CSV roundtrip changed data")
	}
	common := []byte("Title,User Name,Password,URL,Notes\nSynthetic,fixture,not-real,https://example.invalid,note\n")
	if entries, err = readCSV(common); err != nil || len(entries) != 1 || entries[0].Login.Username != "fixture" {
		t.Fatal("KeePass-style CSV import", err)
	}
}
func TestImportBudgetsAndBitwarden(t *testing.T) {
	if _, err := DecodeEntries([]byte(`{"encrypted":true,"items":[]}`)); err == nil {
		t.Fatal("encrypted Bitwarden JSON accepted")
	}
	input := []byte(`{"encrypted":false,"items":[{"type":1,"name":"Synthetic","login":{"username":"fixture","password":"not-real","uris":[{"uri":"https://example.invalid"}]}}]}`)
	entries, err := DecodeEntries(input)
	if err != nil || len(entries) != 1 || entries[0].Login.Password != "not-real" {
		t.Fatal("Bitwarden conversion", err)
	}
	if _, err = DecodeEntries([]byte(`[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]`)); err == nil {
		t.Fatal("depth not bounded")
	}
}
