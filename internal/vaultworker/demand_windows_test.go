//go:build windows

package vaultworker

import (
	"bei3mat6.mygo/internal/otpservice"
	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
	w "bei3mat6.mygo/internal/workerwire"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtectedWorkerDemandReadAndSecretPreservingEdit(t *testing.T) {
	exe := buildWorkers(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c := startTestClient(t, ctx, exe)
	path := filepath.Join(t.TempDir(), "demand.b3vault")
	password := []byte("Demand-synthetic-password-2026")
	st, err := c.Create(ctx, path, password, 1)
	if err != nil {
		t.Fatal(err)
	}
	id, other := testID(41), testID(42)
	tokenID := testID(43)
	entry := r.Entry{ID: hex.EncodeToString(id[:]), Kind: "login", Title: "one", Login: &r.Login{Username: "account", Password: "SYNTHETIC-NOT-IN-VIEW"}}
	second := r.Entry{ID: hex.EncodeToString(other[:]), Kind: "text", Title: "two", Text: &r.Text{Body: "SYNTHETIC-UNREQUESTED-BODY"}}
	second.Links = []string{entry.ID}
	token := r.Entry{ID: hex.EncodeToString(tokenID[:]), Kind: "totp", Title: "token", TOTP: &r.TOTP{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}}
	a, _ := r.Encode(entry)
	b, _ := r.Encode(second)
	tokenBytes, _ := r.Encode(token)
	defer clear(tokenBytes)
	defer clear(a)
	defer clear(b)
	st, err = c.SaveEntries(ctx, []EntryChange{{ID: id, Payload: a}, {ID: other, Payload: b}, {ID: tokenID, Payload: tokenBytes}}, st.Revision, testID(100))
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	st, err = c.Unlock(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	summaries, err := c.Summaries(ctx, st.Revision, f.ID{}, 256)
	if err != nil || len(summaries) != 3 {
		t.Fatal("summaries", err)
	}
	if n, e := c.EntryReadCount(ctx); e != nil || n != 0 {
		t.Fatal("listing decrypted entry bodies", n, e)
	}
	view, err := c.ProjectEntry(ctx, id, st.Revision, w.ProjectView, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(view, []byte(entry.Login.Password)) || bytes.Contains(view, []byte(second.Text.Body)) {
		t.Fatal("view released unrequested secrets")
	}
	d := w.Decoder{Data: view}
	keep := d.U16()
	patch, err := r.DecodeView(id, d.Bytes(f.MaxPayload-16))
	clear(view)
	if err != nil || d.Done() != nil || keep != w.SecretPassword || patch.Login.Password != "" {
		t.Fatal("invalid sanitized view", err)
	}
	if n, e := c.EntryReadCount(ctx); e != nil || n != 1 {
		t.Fatal("view read more than one body", n, e)
	}
	secret, err := c.ProjectEntry(ctx, id, st.Revision, w.ProjectSecret, w.SecretPassword, 0)
	if err != nil || string(secret) != entry.Login.Password {
		t.Fatal("explicit reveal", err)
	}
	clear(secret)
	preview, err := c.PreviewTOTP(ctx, tokenID, st.Revision, 8, 60, "SHA256", 1735689600)
	if err != nil {
		t.Fatal(err)
	}
	params := *token.TOTP
	params.Digits, params.Period, params.Algorithm = 8, 60, "SHA256"
	expected, _, _ := otpservice.Code(params, time.Unix(1735689600, 0))
	pd := w.Decoder{Data: preview}
	if string(pd.Bytes(8)) != expected {
		t.Fatal("unsaved TOTP preview used stored parameters")
	}
	clear(preview)
	patch.Login.Username = "edited account"
	encoded, err := r.EncodePatch(patch)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	st, err = c.SaveEntries(ctx, []EntryChange{{ID: id, Payload: encoded, KeepSecrets: keep}}, st.Revision, testID(101))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.ReadRecord(ctx, id, f.EntryRecord)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := r.DecodeEntry(id, raw)
	clear(raw)
	if err != nil || saved.Login.Password != entry.Login.Password || saved.Login.Username != "edited account" {
		t.Fatal("hidden password lost on edit", err)
	}
	if _, err = c.ProjectEntry(ctx, id, st.Revision-1, w.ProjectSecret, w.SecretPassword, 0); !errors.Is(err, s.ErrConflict) {
		t.Fatal("stale field request accepted", err)
	}
	if err = c.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	readsBeforeSummary, err := c.EntryReadCount(ctx)
	if err != nil {
		t.Fatal(err)
	}
	summaries, err = c.Summaries(ctx, st.Revision, f.ID{}, 16)
	if err != nil || len(summaries) != 3 {
		t.Fatal("summary listing after verify", err, len(summaries))
	}
	readsAfterSummary, err := c.EntryReadCount(ctx)
	if err != nil || readsAfterSummary != readsBeforeSummary {
		t.Fatalf("summary listing read entry bodies: before=%d after=%d", readsBeforeSummary, readsAfterSummary)
	}
	for _, sm := range summaries {
		if sm.Title == "UNREQUESTED-BODY" {
			t.Fatal("body sentinel leaked into summary index")
		}
	}
	st, err = c.Delete(ctx, id, st.Revision, testID(102))
	if err != nil {
		t.Fatal(err)
	}
	raw, err = c.ReadRecord(ctx, other, f.EntryRecord)
	if err != nil {
		t.Fatal(err)
	}
	linked, err := r.DecodeEntry(other, raw)
	clear(raw)
	if err != nil || len(linked.Links) != 0 || linked.Text.Body != second.Text.Body {
		t.Fatal("unloaded incoming link cleanup lost data", err)
	}
}

func TestWorkerRefusesOverwriteOrDeleteOfFutureSchemaRecord(t *testing.T) {
	exe := buildWorkers(t)
	path := filepath.Join(t.TempDir(), "future-record.b3vault")
	password := []byte("Future-record-guard-synthetic-2026")
	store, err := s.Create(path, password, 1)
	if err != nil {
		t.Fatal(err)
	}
	futureID := testID(150)
	hexID := fmt.Sprintf("%x", futureID)
	futurePayload := []byte(`{"SchemaVersion":2,"ID":"` + hexID + `","Kind":"text","Title":"Future v2","Notes":"","Favorite":false,"Created":1,"Updated":1,"Used":0,"Links":null,"Attachments":null,"Text":{"Body":"future"}}`)
	if err := store.PutEntry(futureID, []byte("future synthetic summary"), futurePayload, store.Revision(), testID(151)); err != nil {
		store.Close()
		t.Fatal(err)
	}
	store.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := Start(ctx, exe)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	st, err := c.Unlock(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := r.Encode(r.Entry{ID: hexID, Kind: "text", Title: "Overwrite Attempt", Created: 1, Updated: 2, Text: &r.Text{Body: "downgraded"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.PutRecord(ctx, futureID, f.EntryRecord, replacement, st.Revision, testID(152)); !errors.Is(err, s.ErrUnsupported) {
		t.Fatalf("PutRecord overwrote future-schema record: got %v", err)
	}
	if _, err = c.SaveEntries(ctx, []EntryChange{{ID: futureID, Payload: replacement}}, st.Revision, testID(153)); !errors.Is(err, s.ErrUnsupported) && !errors.Is(err, ErrInvalid) {
		t.Fatalf("SaveEntries(Put) overwrote future-schema record: got %v", err)
	}
	if _, err = c.Delete(ctx, futureID, st.Revision, testID(154)); !errors.Is(err, s.ErrUnsupported) {
		t.Fatalf("Delete removed future-schema record: got %v", err)
	}
	if _, err = c.SaveEntries(ctx, []EntryChange{{ID: futureID, Delete: true}}, st.Revision, testID(155)); !errors.Is(err, s.ErrUnsupported) && !errors.Is(err, ErrInvalid) {
		t.Fatalf("SaveEntries(Delete) removed future-schema record: got %v", err)
	}
	c.Close()

	// Verify the original v2 record bytes remain untouched in the vault.
	l, err := s.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	verifyStore, err := l.Unlock(password)
	if err != nil {
		t.Fatal(err)
	}
	defer verifyStore.Close()
	got, err := verifyStore.ReadRecord(futureID)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(futurePayload) {
		t.Fatalf("future-schema record was mutated: got %s", got)
	}
}

func TestV5WorkerTenThousandDeleteAndMaintenance(t *testing.T) {
	exe := buildWorkers(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "large.b3vault")
	pass := []byte("Large-fixture-password-2026")
	next := []byte("Large-fixture-new-password-2026")
	store, err := s.Create(path, pass, 1)
	if err != nil {
		t.Fatal(err)
	}
	const count = 10000
	makeID := func(i int) f.ID { id := f.ID{0x79, 0x14}; binary.BigEndian.PutUint32(id[12:], uint32(i)); return id }
	batch, err := store.BeginEntries(store.Revision(), testID(151))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= count; i++ {
		id := makeID(i)
		val := r.Entry{ID: fmt.Sprintf("%x", id), Kind: "text", Title: fmt.Sprintf("Entry %05d", i), Text: &r.Text{Body: "Synthetic large vault body"}}
		if i == count {
			val.Links = []string{fmt.Sprintf("%x", makeID(1))}
		}
		payload, err := r.Encode(val)
		if err != nil {
			t.Fatal(err)
		}
		summary := w.Encoder{}
		w.EntrySummary{ID: w.ID(id), Kind: val.Kind, Title: val.Title}.Encode(&summary)
		summary.U16(uint16(len(val.Links)))
		if i == count {
			summary.ID(w.ID(makeID(1)))
		}
		if err = batch.PutEntry(id, summary.Data, payload); err != nil {
			t.Fatal(err)
		}
	}
	if err = batch.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c := startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	st, err := c.Unlock(ctx, pass)
	if err != nil {
		t.Fatal(err)
	}
	stats := func() (uint64, uint64) {
		t.Helper()
		reads, e := c.EntryReadCount(ctx)
		if e != nil {
			t.Fatal(e)
		}
		starts, e := c.ParserStartCount(ctx)
		if e != nil {
			t.Fatal(e)
		}
		return reads, starts
	}
	reads, starts := stats()
	now := time.Now()
	st, err = c.SaveEntries(ctx, []EntryChange{{ID: makeID(1), Delete: true}}, st.Revision, testID(152))
	if err != nil {
		t.Fatal(err)
	}
	gotReads, gotStarts := stats()
	if gotReads-reads != 2 || gotStarts-starts != 3 {
		t.Fatalf("delete: body reads=%d parser starts=%d", gotReads-reads, gotStarts-starts)
	}
	deltas, err := c.EntryDeltas(ctx, st.Revision)
	if err != nil || len(deltas) != 2 || !deltas[0].Deleted || deltas[0].Summary.ID != w.ID(makeID(1)) || deltas[1].Deleted || deltas[1].Summary.ID != w.ID(makeID(count)) {
		t.Fatalf("wrong incremental refresh: %+v %v", deltas, err)
	}
	linked, err := c.ReadRecord(ctx, makeID(count), f.EntryRecord)
	if err != nil {
		t.Fatal(err)
	}
	record, err := r.DecodeEntry(makeID(count), linked)
	clear(linked)
	if err != nil || len(record.Links) != 0 {
		t.Fatal("incoming relation not removed", err)
	}
	t.Logf("delete: %v, %d body reads, %d LPAC starts, %d deltas", time.Since(now), gotReads-reads, gotStarts-starts, len(deltas))

	oldRevision := st.Revision
	record.Title = "Edited once without a catalog scan"
	edited, err := r.Encode(record)
	if err != nil {
		t.Fatal(err)
	}
	reads, starts = stats()
	st, err = c.SaveEntries(ctx, []EntryChange{{ID: makeID(count), Payload: edited}}, st.Revision, testID(155))
	clear(edited)
	if err != nil {
		t.Fatal(err)
	}
	deltas, err = c.EntryDeltas(ctx, st.Revision)
	if err != nil || len(deltas) != 1 || deltas[0].Deleted || deltas[0].Summary.Title != record.Title {
		t.Fatal("single-entry update was not incremental", err)
	}
	gotReads, gotStarts = stats()
	if gotReads-reads != 1 || gotStarts-starts != 2 {
		t.Fatal("single-entry edit touched unrelated data", gotReads-reads, gotStarts-starts)
	}
	if _, err = c.EntryDeltas(ctx, oldRevision); !errors.Is(err, s.ErrConflict) {
		t.Fatal("old revision got new deltas", err)
	}
	t.Logf("single-entry edit: %d body reads, %d LPAC starts, %d delta", gotReads-reads, gotStarts-starts, len(deltas))

	maintenance := func(label string, run func() error) {
		t.Helper()
		reads, starts := stats()
		at := time.Now()
		if err := run(); err != nil {
			t.Fatal(label, err)
		}
		after, started := stats()
		wantStarts := uint64((count - 1 + w.MaxValidationRecords - 1) / w.MaxValidationRecords)
		if started-starts != wantStarts || after-reads != count-1 {
			t.Fatalf("%s: body validation reads=%d, parser starts=%d", label, after-reads, started-starts)
		}
		t.Logf("%s: %v, %d body reads for parser validation, %d LPAC starts", label, time.Since(at), after-reads, started-starts)
	}
	maintenance("backup", func() error { return c.ExportVault(ctx, filepath.Join(dir, "backup.b3vault"), pass, nil, 1, false) })
	maintenance("rotate password", func() error { var e error; st, e = c.Rotate(ctx, pass, next, 1, testID(153)); return e })
	maintenance("enable recovery", func() error {
		code, state, e := c.SetRecovery(ctx, next, true, 1, testID(154))
		if e == nil && (code == "" || !state.Health.RecoveryEnabled) {
			return errors.New("recovery was not enabled")
		}
		return e
	})
	reads, starts = stats()
	at := time.Now()
	out := filepath.Join(dir, "large-synthetic.json")
	if err = c.ExportThirdParty(ctx, out, "export-json", next, nil); err != nil {
		t.Fatal("large third-party export", err)
	}
	gotReads, gotStarts = stats()
	wants := uint64((count-1+w.MaxValidationRecords-1)/w.MaxValidationRecords + 1)
	if gotReads-reads != count-1 || gotStarts-starts != wants {
		t.Fatal("large export did not use bounded validation batches", gotReads-reads, gotStarts-starts)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	values, err := r.DecodeEntryList(raw)
	clear(raw)
	if err != nil || len(values) != count-1 {
		t.Fatal("exported wrong number of entries", len(values), err)
	}
	t.Logf("JSON export: %v, %d validated records, %d LPAC starts including conversion", time.Since(at), len(values), gotStarts-starts)

}

func TestV5WorkerRepairSummaryAfterRejectedBackup(t *testing.T) {
	exe := buildWorkers(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "repair.b3vault")
	pass := []byte("Repair-summary-fixture-2026")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c := startTestClient(t, ctx, exe)
	st, err := c.Create(ctx, path, pass, 1)
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	offset := stat.Size()
	id := testID(41)
	val := r.Entry{ID: fmt.Sprintf("%x", id), Kind: "text", Title: "Find after repair", Text: &r.Text{Body: "Valid body"}}
	body, err := r.Encode(val)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.SaveEntries(ctx, []EntryChange{{ID: id, Payload: body}}, st.Revision, testID(44)); err != nil {
		t.Fatal(err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte{0}
	if _, err = file.ReadAt(raw, offset); err == nil {
		raw[0] ^= 1
		_, err = file.WriteAt(raw, offset)
	}
	file.Close()
	if err != nil {
		t.Fatal(err)
	}

	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	st, err = c.Unlock(ctx, pass)
	if err != nil {
		t.Fatal(err)
	}
	sums, err := c.Summaries(ctx, st.Revision, f.ID{}, 256)
	if err != nil || len(sums) != 1 || !sums[0].Damaged {
		t.Fatal("missing damaged thumbnail", err)
	}
	backup := filepath.Join(dir, "repaired-backup.b3vault")
	if err = c.ExportVault(ctx, backup, pass, nil, 1, false); !errors.Is(err, s.ErrSummaryDamaged) {
		t.Fatal("wrong backup failure", err)
	}
	health, err := c.State(ctx)
	if err != nil || health.Health.NeedsRecovery {
		t.Fatal("summary invalidated unrelated writes", err)
	}
	st, err = c.RepairSummary(ctx, id, st.Revision, testID(45))
	if err != nil {
		t.Fatal(err)
	}
	deltas, err := c.EntryDeltas(ctx, st.Revision)
	if err != nil || len(deltas) != 1 || deltas[0].Summary.Title != val.Title || deltas[0].Summary.Damaged {
		t.Fatal("missing repaired delta", err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	st, err = c.Unlock(ctx, pass)
	if err != nil {
		t.Fatal(err)
	}
	sums, err = c.Summaries(ctx, st.Revision, f.ID{}, 256)
	if err != nil || len(sums) != 1 || sums[0].Title != val.Title {
		t.Fatal("repair not durable", err)
	}
	if err = c.ExportVault(ctx, backup, pass, nil, 1, false); err != nil {
		t.Fatal("backup after repair", err)
	}
}

func TestV5WorkerPersistsMaximumStoredTOTPSummary(t *testing.T) {
	exe := buildWorkers(t)
	path := filepath.Join(t.TempDir(), "max-summary.b3vault")
	pass := []byte("Maximum-summary-synthetic-password-2026")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c := startTestClient(t, ctx, exe)
	st, err := c.Create(ctx, path, pass, 1)
	if err != nil {
		t.Fatal(err)
	}
	id := testID(51)
	row := r.Entry{ID: fmt.Sprintf("%x", id), Kind: "totp", Title: strings.Repeat("t", 1024), TOTP: &r.TOTP{Account: strings.Repeat("a", 65536), Provider: strings.Repeat("p", 65536), Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}}
	for i := 0; i < 64; i++ {
		row.Tags = append(row.Tags, fmt.Sprintf("%02d%s", i, strings.Repeat("x", 62)))
	}
	for i := 1; i <= 1024; i++ {
		link := f.ID{0x80}
		binary.BigEndian.PutUint32(link[12:], uint32(i))
		row.Links = append(row.Links, fmt.Sprintf("%x", link))
	}
	b, err := r.Encode(row)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.SaveEntries(ctx, []EntryChange{{ID: id, Payload: b}}, st.Revision, testID(52)); err != nil {
		t.Fatal("worker refused legal maximum TOTP record", err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	// The storage-side assertion measures the actual parser projection committed
	// by the worker, including private Links, rather than duplicating its size math.
	locked, err := s.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	store, err := locked.Unlock(pass)
	if err != nil {
		locked.Close()
		t.Fatal(err)
	}
	raw, err := store.ReadEntrySummary(id)
	store.Close()
	if err != nil || len(raw) == 0 || len(raw) > f.MaxSummaryPayload {
		t.Fatalf("stored summary bytes = %d (max %d): %v", len(raw), f.MaxSummaryPayload, err)
	}
	clear(raw)

	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	st, err = c.Unlock(ctx, pass)
	if err != nil {
		t.Fatal(err)
	}
	wantSub, wantKW := r.SummaryIndex(row)
	got, err := c.Summaries(ctx, st.Revision, f.ID{}, 16)
	if err != nil || len(got) != 1 || got[0].ID != w.ID(id) || got[0].Title != row.Title || got[0].Subtitle != wantSub || got[0].Keywords != wantKW || len(got[0].Tags) != 64 {
		t.Fatal("max summary failed reopen/query", err)
	}
	if reads, err := c.EntryReadCount(ctx); err != nil || reads != 0 {
		t.Fatal("max summary query read body", reads, err)
	}
}

func TestV5ThirdPartyExportSkipsDamagedDraft(t *testing.T) {
	exe := buildWorkers(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "only-saved.b3vault")
	pass := []byte("Only-saved-export-synthetic-2026")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c := startTestClient(t, ctx, exe)
	st, err := c.Create(ctx, path, pass, 1)
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	draftID := st.Systems.Drafts
	id := testID(58)
	draft, err := r.EncodeAuxiliary(draftID, f.DraftRecord, r.Draft{Entry: r.Entry{ID: fmt.Sprintf("%x", id), Kind: "text", Title: "Unsaved scratch", Text: &r.Text{Body: "Scratch"}}})
	if err != nil {
		t.Fatal(err)
	}
	st, err = c.PutRecord(ctx, draftID, f.DraftRecord, draft, st.Revision, testID(61))
	if err != nil {
		t.Fatal(err)
	}
	row := r.Entry{ID: fmt.Sprintf("%x", id), Kind: "text", Title: "Saved synthetic entry", Text: &r.Text{Body: "Saved"}}
	b, err := r.Encode(row)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.SaveEntries(ctx, []EntryChange{{ID: id, Payload: b}}, st.Revision, testID(62)); err != nil {
		t.Fatal(err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte{0}
	if _, err = file.ReadAt(bad, stat.Size()); err == nil {
		bad[0] ^= 1
		_, err = file.WriteAt(bad, stat.Size())
	}
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	c = startTestClient(t, ctx, exe)
	if _, err = c.Open(ctx, path, true); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Unlock(ctx, pass); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "saved.json")
	if err = c.ExportThirdParty(ctx, out, "export-json", pass, nil); err != nil {
		t.Fatal("draft blocked saved-entry export", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	got, err := r.DecodeEntryList(raw)
	if err != nil || len(got) != 1 || got[0].Title != row.Title {
		t.Fatal("draft entered saved-only export", err)
	}
}
