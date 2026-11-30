package parserworker

import (
	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	w "bei3mat6.mygo/internal/workerwire"
	"fmt"
	"strings"
	"testing"
)

func TestPhoneSecretProjectionDoesNotDuplicateDialCode(t *testing.T) {
	id := f.ID{1}
	v := r.Entry{ID: "01000000000000000000000000000000", Kind: "phone", Phone: &r.Phone{DialCode: "86", Number: "000000"}}
	b, err := r.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(b)
	e := w.Encoder{}
	e.ID(id)
	e.U16(w.ProjectSecret)
	e.U16(w.SecretPhone)
	e.U64(0)
	e.Bytes(b)
	e.Bytes(nil)
	d := w.Decoder{Data: e.Data}
	out, err := project(&d)
	defer clear(out)
	clear(e.Data)
	if err != nil || string(out) != "000000" {
		t.Fatal("editor received a display-formatted number", err)
	}
}

func TestProjectViewStripsCustomSecretAndMergePreservesIt(t *testing.T) {
	id := f.ID{2}
	v := r.Entry{
		SchemaVersion: r.CurrentEntrySchemaVersion,
		ID:            "02000000000000000000000000000000",
		Kind:          "login",
		Title:         "A08 Custom Secret",
		Tags:          []string{"infra"},
		CustomFields: []r.CustomField{
			{Name: "Region", Kind: "text", Value: "us-west"},
			{Name: "Token", Kind: "secret", Value: "synth-custom-token-99"},
		},
		Login: &r.Login{Username: "u", Password: "p"},
	}
	b, err := r.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(b)

	// ProjectView must strip secret custom field value while preserving non-secret fields.
	e := w.Encoder{}
	e.ID(id)
	e.U16(w.ProjectView)
	e.U16(0)
	e.U64(0)
	e.Bytes(b)
	e.Bytes(nil)
	d := w.Decoder{Data: e.Data}
	out, err := project(&d)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(out)
	vd := w.Decoder{Data: out}
	flags := vd.U16()
	viewPayload := vd.Bytes(f.MaxPayload - 16)
	if vd.Done() != nil || flags&w.SecretPassword == 0 {
		t.Fatalf("unexpected view flags=%x err=%v", flags, vd.Done())
	}
	view, err := r.DecodeView(id, viewPayload)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.CustomFields) != 2 || view.CustomFields[0].Value != "us-west" || view.CustomFields[1].Value != "" {
		t.Fatalf("ProjectView leaked or dropped custom fields: %+v", view.CustomFields)
	}

	// ProjectMerge must preserve the stripped custom secret value when editing title.
	view.Title = "A08 Custom Secret Edited"
	patchBytes, err := r.EncodePatch(view)
	if err != nil {
		t.Fatal(err)
	}
	me := w.Encoder{}
	me.ID(id)
	me.U16(w.ProjectMerge)
	me.U16(flags)
	me.U64(0)
	me.Bytes(b)
	me.Bytes(patchBytes)
	md := w.Decoder{Data: me.Data}
	mergedBytes, err := project(&md)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := r.DecodeEntry(id, mergedBytes)
	if err != nil {
		t.Fatal(err)
	}
	if merged.Title != "A08 Custom Secret Edited" || merged.Login.Password != "p" || merged.CustomFields[1].Value != "synth-custom-token-99" {
		t.Fatalf("ProjectMerge lost secret custom field or password: %+v", merged)
	}
}

func TestDuplicateNameCustomSecretsPreserveEmptySlotOrder(t *testing.T) {
	id := f.ID{3}
	v := r.Entry{
		SchemaVersion: r.CurrentEntrySchemaVersion,
		ID:            "03000000000000000000000000000000",
		Kind:          "text",
		Title:         "Dup Names",
		CustomFields: []r.CustomField{
			{Name: "API Key", Kind: "secret", Value: ""},
			{Name: "API Key", Kind: "secret", Value: "value-B"},
		},
		Text: &r.Text{Body: "ok"},
	}
	b, err := r.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(b)

	// ProjectView strips secret values and sets SecretCustom.
	e := w.Encoder{}
	e.ID(id)
	e.U16(w.ProjectView)
	e.U16(0)
	e.U64(0)
	e.Bytes(b)
	e.Bytes(nil)
	d := w.Decoder{Data: e.Data}
	out, err := project(&d)
	if err != nil {
		t.Fatal(err)
	}
	vd := w.Decoder{Data: out}
	flags := vd.U16()
	viewPayload := vd.Bytes(f.MaxPayload - 16)
	if vd.Done() != nil || flags&w.SecretCustom == 0 {
		t.Fatalf("expected SecretCustom flag, got %x", flags)
	}
	view, err := r.DecodeView(id, viewPayload)
	if err != nil {
		t.Fatal(err)
	}
	view.Title = "Dup Names Edited"
	patchBytes, err := r.EncodePatch(view)
	if err != nil {
		t.Fatal(err)
	}
	me := w.Encoder{}
	me.ID(id)
	me.U16(w.ProjectMerge)
	me.U16(flags)
	me.U64(0)
	me.Bytes(b)
	me.Bytes(patchBytes)
	md := w.Decoder{Data: me.Data}
	mergedBytes, err := project(&md)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := r.DecodeEntry(id, mergedBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.CustomFields) != 2 || merged.CustomFields[0].Value != "" || merged.CustomFields[1].Value != "value-B" {
		t.Fatalf("duplicate-name custom secrets shifted across empty slot: %+v", merged.CustomFields)
	}
}

func TestNearLimitLegacyEntryStillProjectsAndSavesWithoutExpansion(t *testing.T) {
	id := f.ID{1}
	entry := r.Entry{ID: fmt.Sprintf("%x", id), Kind: "text", Title: "a", Notes: strings.Repeat("n", 512<<10), Text: &r.Text{}}
	for i := 0; i < 64; i++ {
		entry.CustomFields = append(entry.CustomFields, r.CustomField{Name: "legacy", Kind: "text", Value: "v"})
	}
	seed, err := r.Encode(entry)
	if err != nil {
		t.Fatal(err)
	}
	entry.Text.Body = strings.Repeat("b", f.MaxPayload-16-len(seed))
	clear(seed)
	raw, err := r.Encode(entry)
	if err != nil || len(raw) != f.MaxPayload-16 {
		t.Fatal("bad fixture", len(raw), err)
	}
	invoke := func(mode uint16, extra []byte) []byte {
		t.Helper()
		req := w.Encoder{}
		req.ID(id)
		req.U16(mode)
		req.U16(0)
		req.U64(0)
		req.Bytes(raw)
		req.Bytes(extra)
		d := w.Decoder{Data: req.Data}
		b, err := project(&d)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	projected := w.Decoder{Data: invoke(w.ProjectView, nil)}
	_ = projected.U16()
	payload := projected.Bytes(f.MaxEntryView)
	if len(payload) <= f.MaxPayload-16 || projected.Done() != nil {
		t.Fatal("fixture did not exercise projection overhead")
	}
	view, err := r.DecodeView(id, payload)
	if err != nil || view.CustomFields[0].ID == "" {
		t.Fatal("legacy view failed", err)
	}
	view.Title = "b"
	patch, err := r.EncodePatch(view)
	if err != nil {
		t.Fatal(err)
	}
	saved := invoke(w.ProjectMerge, patch)
	got, err := r.DecodeEntry(id, saved)
	if err != nil || got.Title != "b" || len(saved) != len(raw) || got.CustomFields[0].ID != "" {
		t.Fatal("legacy unchanged slots did not retain compact representation", err)
	}
}

func TestNearLimitDraftViewRedactsWithoutDiskBudgetRegression(t *testing.T) {
	id := f.ID{2}
	draft := r.Draft{Entry: r.Entry{ID: fmt.Sprintf("%x", f.ID{3}), Kind: "text", Title: "draft", Notes: strings.Repeat("n", 512<<10), Text: &r.Text{}}}
	for i := 0; i < 64; i++ {
		draft.Entry.CustomFields = append(draft.Entry.CustomFields, r.CustomField{Name: "unreleased", Kind: "secret", Value: "x"})
	}
	seed, err := r.EncodeAuxiliary(id, f.DraftRecord, draft)
	if err != nil {
		t.Fatal(err)
	}
	draft.Entry.Text.Body = strings.Repeat("b", f.MaxPayload-16-len(seed))
	clear(seed)
	raw, err := r.EncodeAuxiliary(id, f.DraftRecord, draft)
	if err != nil || len(raw) != f.MaxPayload-16 {
		t.Fatal("bad draft fixture", len(raw), err)
	}
	projected, err := projectDraft(id, w.ProjectDraftView, 0, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := w.Decoder{Data: projected}
	flag, b := d.U16(), d.Bytes(f.MaxEntryView)
	if flag != 1 || d.Done() != nil || len(b) <= len(raw) {
		t.Fatal("fixture missed redacted expansion")
	}
	view, err := r.DecodeDraftView(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range view.Entry.CustomFields {
		if field.Value != "" || !field.Preserve || field.ID == "" {
			t.Fatal("draft projection leaked or lost a field")
		}
	}
	payload := w.Encoder{}
	payload.ID(id)
	payload.Bytes(raw)
	saved, err := projectDraft(id, w.ProjectFreezeDraft, uint16(f.DraftRecord), b, payload.Data)
	if err != nil || len(saved) != len(raw) {
		t.Fatal("compact restaging of legacy draft failed", len(saved), err)
	}
}

func TestProjectTextBodyPreservesOnlySavedBytes(t *testing.T) {
	id := f.ID{1}
	for _, tc := range []struct {
		name, body string
		kind       string
		trashed    bool
	}{
		{name: "unicode-newlines", kind: "text", body: "原文😀\r\n第二行\n\t "},
		{name: "empty", kind: "text"},
		{name: "trashed", kind: "text", trashed: true},
		{name: "other-type", kind: "login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := r.Entry{ID: fmt.Sprintf("%x", id), Kind: tc.kind, Title: "title", Notes: "not part of the body"}
			if tc.kind == "text" {
				v.Text = &r.Text{Body: tc.body}
			} else {
				v.Login = &r.Login{Password: "not in text output"}
			}
			if tc.trashed {
				v.TrashedAt = 1
			}
			body, err := r.Encode(v)
			if err != nil {
				t.Fatal(err)
			}
			e := w.Encoder{}
			e.ID(id)
			e.U16(w.ProjectTextBody)
			e.U16(0)
			e.U64(0)
			e.Bytes(body)
			e.Bytes(nil)
			d := w.Decoder{Data: e.Data}
			got, err := project(&d)
			defer clear(got)
			if tc.kind != "text" || tc.trashed {
				if err == nil || len(got) != 0 {
					t.Fatal("projection released an unsupported entry")
				}
			} else if err != nil || string(got) != tc.body {
				t.Fatalf("body bytes differ: %q: %v", got, err)
			}
		})
	}
}
