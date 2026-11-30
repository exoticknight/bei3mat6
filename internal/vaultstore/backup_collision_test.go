package vaultstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupExistingDestinationReturnsTypedError(t *testing.T) {
	store, _ := mustCreate(t)
	defer store.Close()
	path := filepath.Join(t.TempDir(), "existing.b3vault")
	before := []byte("synthetic existing destination")
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	err := store.ExportNew(path, password, nil, 1, false)
	if !errors.Is(err, ErrExportDestination) || !errors.Is(err, os.ErrExist) {
		t.Fatalf("backup collision did not retain the destination error: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatal("backup collision changed the existing destination", err)
	}
}
