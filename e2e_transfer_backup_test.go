//go:build windows || (darwin && b3_business_test)

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestE2E_BackupRestoreAndTextExport(t *testing.T) {
	worker := buildGUIWorkers(t)
	s := newE2ESession(t, worker)

	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "source.b3vault")
	backupPath := filepath.Join(dir, "backup.b3vault")
	restoredPath := filepath.Join(dir, "restored.b3vault")
	pw := "Synthetic-Backup-Pass-01!"
	pwRestored := "Synthetic-Restored-Pass-02!"

	s.createVault(vaultPath, pw)

	// 1. Save a text entry.
	s.app.add("text")
	note := s.app.current()
	note.Title = "Recovery Note"
	note.Text.Body = "Line 1\nLine 2\n"
	s.app.touch(note)
	s.app.save()
	s.waitUntil("note saved", func() bool { return !s.app.busy && !s.app.editing })

	// 2. Export raw text body and verify exact byte preservation.
	txtPath := filepath.Join(dir, "note.txt")
	s.app.toolAction = "export-text"
	s.app.textExportID = note.ID
	s.app.toolPath = txtPath
	s.app.toolPassword = pw
	s.app.recoveryConsent = true
	s.app.runTextExport()
	s.waitUntil("raw text exported", func() bool { return !s.app.busy && s.app.toolCompleted })
	gotTxt, err := os.ReadFile(txtPath)
	if err != nil {
		t.Fatalf("read exported text: %v", err)
	}
	if string(gotTxt) != "Line 1\nLine 2\n" {
		t.Fatalf("exported text = %q, want exact body", string(gotTxt))
	}

	// 3. Create full encrypted backup.
	s.app.chooseTool("backup")
	s.app.toolPassword = pw
	s.app.toolPath = backupPath
	s.app.runDataOperation()
	s.waitUntil("backup created", func() bool { return !s.app.busy && s.app.toolCompleted })

	// 4. Restore backup into an independent new vault with a new password.
	s.app.finish("lock")
	s.app.startRestore()
	s.app.restoreSource = backupPath
	s.app.toolPassword = pw
	s.app.previewRestore()
	s.waitUntil("backup verified", func() bool { return !s.app.busy && s.app.toolStep == 1 })

	s.app.toolStep = 2
	s.app.toolPath = restoredPath
	s.app.toolNew = pwRestored
	s.app.toolConfirm = pwRestored
	s.app.restoreNew()
	s.waitUntil("new vault restored", func() bool { return !s.app.busy && s.app.toolCompleted })

	// 5. Unlock restored vault and confirm data survived independently.
	s.app.closeTools()
	s.unlockVault(restoredPath, pwRestored)
	if len(s.app.entries) != 1 || s.app.entries[0].Title != "Recovery Note" {
		t.Fatalf("unexpected restored entries: %d", len(s.app.entries))
	}
}
