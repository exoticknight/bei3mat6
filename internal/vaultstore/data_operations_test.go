package vaultstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

func TestBackupAndRestoreExcludeDraftsWithoutChangingSource(t *testing.T) {
	s, _ := mustCreate(t)
	defer s.Close()
	record := id(10, 20, 30)
	drafts := []f.ID{id(10, 20, 31), id(200, 100, 1)}
	if err := s.PutEntry(record, []byte("fixture summary"), []byte("saved synthetic entry"), s.Revision(), id(230, 2, 1)); err != nil {
		t.Fatal(err)
	}
	for i, draft := range drafts {
		if err := s.PutRecord(draft, f.DraftRecord, []byte("unsaved synthetic draft"), s.Revision(), id(230, 2, byte(i+2))); err != nil {
			t.Fatal(err)
		}
	}
	before := s.h.root
	for _, independent := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "export.b3vault")
		nextPassword := []byte(nil)
		openPassword := password
		if independent {
			nextPassword = []byte(newPassword)
			openPassword = newPassword
		}
		if err := s.ExportNew(path, password, nextPassword, 1, independent); err != nil {
			t.Fatal(err)
		}
		copied := unlock(t, path, openPassword, true)
		if copied.Counts().Drafts != 0 || copied.Counts().Entries != 1 {
			t.Fatal("export included drafts", copied.Counts())
		}
		for _, draft := range drafts {
			if _, err := copied.ReadRecord(draft); !errors.Is(err, ErrNotFound) {
				t.Fatal("draft still reachable", err)
			}
		}
		if err := copied.Verify(); err != nil {
			t.Fatal(err)
		}
		copied.Close()
	}
	if s.h.root != before || s.Counts().Drafts != 2 {
		t.Fatal("export mutated source drafts")
	}
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryBackupRestoreAndFullRootRevocation(t *testing.T) {
	s, path := mustCreate(t)
	object := id(10, 20, 30)
	if err := s.PutEntry(object, []byte("fixture summary"), []byte("synthetic payload"), s.Revision(), id(230, 1, 1)); err != nil {
		t.Fatal(err)
	}
	originalRoot, originalEpoch := snapshotTestKey(t, s), s.h.identity.Epoch
	defer clear(originalRoot[:])
	code, err := s.SetRecovery(password, true, 1, id(230, 1, 2))
	if err != nil {
		t.Fatal(err)
	}
	if code == "" || !s.Health().RecoveryEnabled || snapshotTestKey(t, s) == originalRoot || s.h.identity.Epoch == originalEpoch {
		t.Fatal("recovery enable did not rotate root")
	}
	backup := filepath.Join(t.TempDir(), "backup.b3vault")
	if err = s.ExportNew(backup, password, nil, 1, false); err != nil {
		t.Fatal(err)
	}
	copied := unlock(t, backup, password, true)
	if copied.h.instance == s.h.instance || copied.h.identity != s.h.identity || copied.h.recovery != s.h.recovery {
		t.Fatal("backup credentials/instance mismatch")
	}
	if err = copied.Verify(); err != nil {
		t.Fatal(err)
	}
	copied.Close()
	restored := filepath.Join(t.TempDir(), "restored.b3vault")
	if err = s.ExportNew(restored, password, newPassword, 1, true); err != nil {
		t.Fatal(err)
	}
	independent := unlock(t, restored, newPassword, true)
	if snapshotTestKey(t, independent) == snapshotTestKey(t, s) || independent.h.identity.Vault == s.h.identity.Vault || independent.h.identity.Epoch == s.h.identity.Epoch || independent.Health().RecoveryEnabled {
		t.Fatal("RestoreNew reused identity, root or recovery")
	}
	if data, err := independent.ReadRecord(object); err != nil || !bytes.Equal(data, []byte("synthetic payload")) {
		t.Fatal("restore lost data")
	}
	independent.Close()
	enabledRoot := snapshotTestKey(t, s)
	defer clear(enabledRoot[:])
	if _, err = s.SetRecovery(password, false, 1, id(230, 1, 3)); err != nil {
		t.Fatal(err)
	}
	if snapshotTestKey(t, s) == enabledRoot || s.Health().RecoveryEnabled {
		t.Fatal("disable did not revoke root")
	}
	s.Close()
	l, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.UnlockRecovery(code); !errors.Is(err, f.ErrAuth) {
		t.Fatal("disabled code still works")
	}
	l.Close()
	// The historical backup retains its historical recovery code, as advertised.
	l, err = Open(backup, true)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := l.UnlockRecovery(code)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err = recovered.RecoverPassword(newPassword, 1, id(230, 1, 4)); err != nil {
		t.Fatal(err)
	}
	recovered.Close()
	l, err = Open(backup, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.Unlock(password); !errors.Is(err, f.ErrAuth) {
		t.Fatal("recovered vault accepted old password")
	}
	if _, err = l.UnlockRecovery(code); !errors.Is(err, f.ErrAuth) {
		t.Fatal("used recovery code was not revoked")
	}
	l.Close()
	reopened := unlock(t, backup, newPassword, true)
	if err = reopened.Verify(); err != nil {
		t.Fatal(err)
	}
}
func TestPrivateExportNoOverwriteAndZone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.csv")
	if err := WritePlainExport(path, []byte("Title,Password\nSynthetic,not-real\n")); err != nil {
		t.Fatal(err)
	}
	if err := WritePlainExport(path, []byte("overwrite")); err == nil {
		t.Fatal("overwrote output")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(got, []byte("Title,")) {
		t.Fatal("export corrupt")
	}
}

func TestRecoverySlotHeadWriteFailures(t *testing.T) {
	s, path := mustCreate(t)
	object := id(10, 20, 30)
	if err := s.PutEntry(object, []byte("fixture summary"), []byte("synthetic"), s.Revision(), id(230, 1, 1)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	baseline, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	probe := memoryFile(baseline)
	st := unlockMemory(t, probe, password)
	if _, err = st.SetRecovery(password, true, 1, id(230, 1, 2)); err != nil {
		t.Fatal(err)
	}
	trace := append([]diskEvent(nil), probe.trace...)
	st.Close()
	// Root rotation faults already have their own matrix. These four events are
	// the new credential head's write/sync and mirror write/sync.
	for cut := max(0, len(trace)-4); cut < len(trace); cut++ {
		for _, partial := range []bool{false, true} {
			disk := memoryFile(baseline)
			current := unlockMemory(t, disk, password)
			disk.fault, disk.partialOrPersist = cut, partial
			if _, err = current.SetRecovery(password, true, 1, id(230, 1, 2)); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("cut %d: %v", cut, err)
			}
			reopened := unlockMemory(t, memoryFile(disk.durable), password)
			if value, err := reopened.ReadRecord(object); err != nil || string(value) != "synthetic" {
				t.Fatal("credential tear lost graph", err)
			}
			if err = reopened.Verify(); err != nil {
				t.Fatal(err)
			}
			if reopened.health.NeedsRecovery {
				if reopened.health.Degraded {
					err = reopened.RepairHead(id(230, 1, 3))
				} else {
					err = reopened.FinishMirror()
				}
				if err != nil {
					t.Fatal("credential recovery", err)
				}
			}
			reopened.Close()
		}
	}
}
