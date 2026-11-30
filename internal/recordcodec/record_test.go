package recordcodec

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

func TestStrictRecordRejection(t *testing.T) {
	var id f.ID
	id[0] = 1
	b, err := Encode(Entry{ID: hex.EncodeToString(id[:]), Kind: "text", Title: "fixture", Text: &Text{Body: "ok"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = Validate(id, f.EntryRecord, b); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"duplicate": append(append(bytes.Clone(b[:len(b)-1]), []byte(`,"Title":"duplicate"`)...), '}'),
		"unknown":   append(append(bytes.Clone(b[:len(b)-1]), []byte(`,"Unexpected":"x"`)...), '}'),
		"utf8":      bytes.Replace(b, []byte(`"fixture"`), []byte{'"', 0xff, '"'}, 1),
		"trailing":  append(bytes.Clone(b), []byte(` {}`)...),
		"deep":      []byte(`{"Text":{"Body":[[[[[[[[[[0]]]]]]]]]]}}`),
	} {
		t.Run(name, func(t *testing.T) {
			if Validate(id, f.EntryRecord, raw) == nil {
				t.Fatal("invalid record accepted")
			}
		})
	}
	wrapped, err := f.WrapRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	wrapped[4] = 1
	if _, err = f.UnwrapRecord(wrapped); err == nil {
		t.Fatal("unknown envelope flags accepted")
	}
}

func TestTokenizerBudgetsBeforeDTOAllocation(t *testing.T) {
	fields := make([]string, 65)
	for j := range fields {
		fields[j] = fmt.Sprintf(`"f%d":0`, j)
	}
	if budgets([]byte("{"+strings.Join(fields[:64], ",")+"}")) != nil {
		t.Fatal("64-field boundary rejected")
	}
	if budgets([]byte("{"+strings.Join(fields, ",")+"}")) == nil {
		t.Fatal("65 fields accepted by tokenizer budget")
	}
	values := make([]string, 1025)
	for j := range values {
		values[j] = "0"
	}
	if budgets([]byte(`{"v":[`+strings.Join(values[:1024], ",")+`]}`)) != nil {
		t.Fatal("1024-element boundary rejected")
	}
	if budgets([]byte(`{"v":[`+strings.Join(values, ",")+`]}`)) == nil {
		t.Fatal("1025 elements accepted before DTO allocation")
	}
}

func TestEvolvableSchemaContractA08(t *testing.T) {
	var id f.ID
	id[0] = 7
	hexID := hex.EncodeToString(id[:])

	// 1. Legacy v1 record without SchemaVersion or extension fields remains valid.
	legacy := []byte(`{"ID":"` + hexID + `","Kind":"text","Title":"legacy","Notes":"ok","Favorite":false,"Created":1,"Updated":1,"Used":0,"Links":null,"Attachments":null,"Text":{"Body":"hello"}}`)
	gotLegacy, err := DecodeEntry(id, legacy)
	if err != nil || gotLegacy.SchemaVersion != 0 || gotLegacy.Title != "legacy" {
		t.Fatalf("legacy v1 entry rejected: %v", err)
	}

	// 2. Evolvable v1 record with Tags, CustomFields, URLs, Archived, TrashedAt round-trips cleanly.
	v1 := Entry{
		SchemaVersion: CurrentEntrySchemaVersion,
		ID:            hexID,
		Kind:          "login",
		Title:         "A08 Fixture",
		Created:       100,
		Updated:       200,
		Tags:          []string{"work", "prod"},
		CustomFields: []CustomField{
			{Name: "Region", Kind: "text", Value: "ap-east"},
			{Name: "API Key", Kind: "secret", Value: "synth-secret-key"},
			{Name: "MFA", Kind: "boolean", Value: "true"},
		},
		URLs: []URLRule{
			{Value: "https://example.invalid/login", Match: "host"},
			{Value: "https://sub.example.invalid", Match: "base_domain"},
		},
		Archived:  true,
		TrashedAt: 300,
		Login:     &Login{Username: "u", Password: "p", URL: "https://example.invalid"},
	}
	enc, err := Encode(v1)
	if err != nil {
		t.Fatalf("encode A08 entry: %v", err)
	}
	dec, err := DecodeEntry(id, enc)
	if err != nil || dec.SchemaVersion != 1 || len(dec.Tags) != 2 || len(dec.CustomFields) != 3 || len(dec.URLs) != 2 || !dec.Archived || dec.TrashedAt != 300 {
		t.Fatalf("decode A08 entry mismatch: %+v err=%v", dec, err)
	}

	// 3. Future schema version on Entry and Settings must be explicitly rejected.
	futureEntry := bytes.Replace(enc, []byte(`"SchemaVersion":1`), []byte(`"SchemaVersion":2`), 1)
	if err := Validate(id, f.EntryRecord, futureEntry); err != ErrUnsupportedSchema {
		t.Fatalf("expected ErrUnsupportedSchema for entry v2, got %v", err)
	}
	futureSettings := []byte(`{"SchemaVersion":2,"Theme":"dark","Locale":"zh-CN","AutoLockSeconds":300,"ClipboardSeconds":30,"ExcludeCapture":false}`)
	if err := Validate(id, f.SettingsRecord, futureSettings); err != ErrUnsupportedSchema {
		t.Fatalf("expected ErrUnsupportedSchema for settings v2, got %v", err)
	}

	// 4. Invalid extension values (duplicate tags, unknown custom field kind, invalid URL match) are rejected.
	badTag := v1
	badTag.Tags = []string{"dup", "dup"}
	if _, err := Encode(badTag); err == nil {
		t.Fatal("duplicate tags accepted")
	}
	badCF := v1
	badCF.CustomFields = []CustomField{{Name: "X", Kind: "unknown_kind", Value: "1"}}
	if _, err := Encode(badCF); err == nil {
		t.Fatal("unknown custom field kind accepted")
	}
	badURL := v1
	badURL.URLs = []URLRule{{Value: "https://example.invalid", Match: "regex_not_allowed"}}
	if _, err := Encode(badURL); err == nil {
		t.Fatal("unsupported URL match rule accepted")
	}
}
