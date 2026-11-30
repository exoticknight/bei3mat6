//go:build darwin || linux || windows

package vaultstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	f "bei3mat6.mygo/internal/vaultformat"
)

const nativeCrashCode = 87

type nativeCommitInterruption struct {
	disk
	checkpoint string
	syncs      int
}

func (d *nativeCommitInterruption) WriteAt(data []byte, offset int64) (int, error) {
	if d.checkpoint == "torn-head" && len(data) == f.HeadSize && (offset == 0 || offset == headB) {
		prefix := len(data) / 2
		n, err := d.disk.WriteAt(data[:prefix], offset)
		if err != nil {
			return n, err
		}
		if n != prefix {
			return n, fmt.Errorf("could not write the torn head prefix")
		}
		if err := d.disk.Sync(); err != nil {
			return n, err
		}
		os.Exit(nativeCrashCode)
	}
	return d.disk.WriteAt(data, offset)
}

func (d *nativeCommitInterruption) Sync() error {
	if err := d.disk.Sync(); err != nil {
		return err
	}
	d.syncs++
	if (d.checkpoint == "records-synced" && d.syncs == 1) ||
		(d.checkpoint == "head-synced" && d.syncs == 2) {
		os.Exit(nativeCrashCode)
	}
	return nil
}

// TestNativeCommitProcessInterruption uses the production file and locking
// implementation. The child exits without defers at the selected write/flush
// boundary. The test does not simulate host power loss or disk write caches.
func TestNativeCommitProcessInterruption(t *testing.T) {
	phase, path := os.Getenv("B3_TEST_NATIVE_COMMIT_PHASE"), os.Getenv("B3_TEST_NATIVE_COMMIT_PATH")
	objects := []f.ID{id(71, 1, 1), id(71, 1, 2)}
	baselineOp, nextOp := id(71, 2, 1), id(71, 2, 2)
	save := func(t *testing.T, store *Store, value string, operation f.ID) {
		t.Helper()
		batch, err := store.BeginEntries(store.Revision(), operation)
		if err != nil {
			t.Fatal(err)
		}
		defer batch.Abort()
		for i, object := range objects {
			summary := []byte(fmt.Sprintf("%s summary %d", value, i))
			payload := []byte(fmt.Sprintf("%s payload %d", value, i))
			if err := batch.PutEntry(object, summary, payload); err != nil {
				t.Fatal(err)
			}
		}
		if err := batch.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(t *testing.T, store *Store, value string, operation f.ID) {
		t.Helper()
		if store.LastOperation() != operation || store.Counts().Entries != uint64(len(objects)) {
			t.Fatal("reopened transaction identity or count did not match")
		}
		for i, object := range objects {
			body, err := store.ReadRecord(object)
			if err != nil || !bytes.Equal(body, []byte(fmt.Sprintf("%s payload %d", value, i))) {
				t.Fatalf("object %d was missing or came from a different revision: %v", i, err)
			}
			summary, err := store.ReadEntrySummary(object)
			if err != nil || !bytes.Equal(summary, []byte(fmt.Sprintf("%s summary %d", value, i))) {
				t.Fatalf("object %d summary came from a different revision: %v", i, err)
			}
		}
		if err := store.Verify(); err != nil {
			t.Fatalf("reopened transaction did not authenticate as a complete graph: %v", err)
		}
	}
	if phase != "" {
		store := unlock(t, path, password, true)
		verify(t, store, "baseline", baselineOp)
		store.d = &nativeCommitInterruption{disk: store.d, checkpoint: phase}
		save(t, store, "updated", nextOp)
		t.Fatal("commit returned instead of reaching the interruption checkpoint")
	}

	store, path := mustCreate(t)
	save(t, store, "baseline", baselineOp)
	baselineRevision := store.Revision()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, checkpoint := range []string{"records-synced", "torn-head", "head-synced"} {
		t.Run(checkpoint, func(t *testing.T) {
			fixture := filepath.Join(t.TempDir(), "中断 合成库.b3vault")
			if err := os.WriteFile(fixture, snapshot, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestNativeCommitProcessInterruption$")
			cmd.Env = append(os.Environ(), "B3_TEST_NATIVE_COMMIT_PHASE="+checkpoint, "B3_TEST_NATIVE_COMMIT_PATH="+fixture)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != nativeCrashCode {
				t.Fatalf("child did not reach %s: %v %s", checkpoint, err, out)
			}
			reopened := unlock(t, fixture, password, true)
			wantRevision := baselineRevision
			value, operation := "baseline", baselineOp
			if checkpoint == "head-synced" {
				wantRevision++
				value, operation = "updated", nextOp
			}
			if reopened.Revision() != wantRevision || reopened.Health().Degraded != (checkpoint == "torn-head") {
				t.Fatalf("unexpected reopened revision or health: %+v", reopened.Health())
			}
			verify(t, reopened, value, operation)
			if checkpoint == "torn-head" {
				if err := reopened.RepairHead(id(71, 2, 3)); err != nil {
					t.Fatal(err)
				}
				if reopened.Health().Degraded || reopened.Health().NeedsRecovery {
					t.Fatalf("torn head remained degraded after repair: %+v", reopened.Health())
				}
				verify(t, reopened, value, id(71, 2, 3))
			}
		})
	}
}
