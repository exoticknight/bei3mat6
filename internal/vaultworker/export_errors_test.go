package vaultworker

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	store "bei3mat6.mygo/internal/vaultstore"
)

func TestExportDestinationFailureSurvivesWorkerResponse(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "已有 导出.csv")
	const original = "original"
	if err := os.WriteFile(existing, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name string
		path string
		want error
	}{
		{"existing output", existing, os.ErrExist},
		{"missing destination", filepath.Join(dir, "missing", "合成 导出.csv"), os.ErrNotExist},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := store.WritePlainExport(test.path, []byte("synthetic export"))
			if !errors.Is(err, test.want) {
				t.Fatalf("storage error = %v, want %v", err, test.want)
			}
			if got := statusError(status(err)); !errors.Is(got, test.want) {
				t.Fatalf("worker response = %v, want %v", got, test.want)
			}
		})
	}
	content, err := os.ReadFile(existing)
	if err != nil || string(content) != original {
		t.Fatalf("existing output changed: %q (%v)", content, err)
	}
}
