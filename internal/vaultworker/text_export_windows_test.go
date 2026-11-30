//go:build windows

package vaultworker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	r "bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	s "bei3mat6.mygo/internal/vaultstore"
)

func TestProtectedWorkerExportsOnlySelectedSavedText(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c := startTestClient(t, ctx, buildWorkers(t))
	password := []byte("synthetic-vault-password")
	passphrase := []byte("synthetic-export-password")
	st, err := c.Create(ctx, filepath.Join(t.TempDir(), "text.b3vault"), password, 1)
	if err != nil {
		t.Fatal(err)
	}
	id := testID(1)
	other := testID(2)
	content := "只导出正文😀\r\n\t  "
	record, err := r.Encode(r.Entry{ID: fmt.Sprintf("%x", id), Kind: "text", Title: "excluded title", Text: &r.Text{Body: content}, Notes: "excluded notes"})
	if err != nil {
		t.Fatal(err)
	}
	record2, err := r.Encode(r.Entry{ID: fmt.Sprintf("%x", other), Kind: "login", Title: "excluded login", Login: &r.Login{Password: "excluded secret"}})
	if err != nil {
		t.Fatal(err)
	}
	st, err = c.SaveEntries(ctx, []EntryChange{{ID: id, Payload: record}, {ID: other, Payload: record2}}, st.Revision, testID(97))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExportTextBody(ctx, id, st.Revision, []byte("invalid"), nil); !errors.Is(err, f.ErrAuth) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := c.ExportTextBody(ctx, id, st.Revision-1, password, nil); !errors.Is(err, s.ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	if _, err := c.ExportTextBody(ctx, other, st.Revision, password, nil); err == nil {
		t.Fatal("exported a non-text record")
	}
	before, err := c.EntryReadCount(ctx)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := c.ExportTextBody(ctx, id, st.Revision, password, nil)
	if err != nil || string(plain) != content {
		t.Fatalf("incorrect text export: %q: %v", plain, err)
	}
	after, err := c.EntryReadCount(ctx)
	if err != nil || after != before+1 {
		t.Fatalf("text export accessed extra records: %d -> %d: %v", before, after, err)
	}
	if _, err := c.ExportTextBody(ctx, id, st.Revision, password, password); !errors.Is(err, ErrInvalid) {
		t.Fatalf("master password reused as export password: %v", err)
	}
	encrypted, err := c.ExportTextBody(ctx, id, st.Revision, password, passphrase)
	if err != nil || !bytes.HasPrefix(encrypted, []byte("age-encryption.org/v1\n")) || bytes.Contains(encrypted, plain) {
		t.Fatalf("invalid encrypted response: %v", err)
	}
	if err := c.Lock(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExportTextBody(ctx, id, st.Revision, password, nil); err == nil {
		t.Fatal("text export succeeded after lock")
	}
}
