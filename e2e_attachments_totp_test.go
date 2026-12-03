//go:build windows || (darwin && b3_business_test)

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestE2E_AttachmentsAndTOTP(t *testing.T) {
	worker := buildGUIWorkers(t)
	s := newE2ESession(t, worker)

	vaultPath := filepath.Join(t.TempDir(), "att-totp.b3vault")
	pw := "Synthetic-AttTotp-Pass-01!"
	s.createVault(vaultPath, pw)

	// 1. Create a TOTP entry and verify live OTP generation inside worker.
	s.app.add("totp")
	totp := s.app.current()
	totp.Title = "GitHub 2FA"
	totp.TOTP.Provider = "GitHub"
	totp.TOTP.Account = "dev@example.invalid"
	totp.TOTP.Secret = "JBSWY3DPEHPK3PXP"
	s.app.touch(totp)
	s.app.save()
	s.waitUntil("totp saved", func() bool { return !s.app.busy && !s.app.editing })

	s.app.finish("lock")
	s.unlockVault(vaultPath, pw)
	s.app.performNavigation("select:" + totp.ID)
	s.waitUntil("totp loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.waitUntil("live OTP computed by worker", func() bool { return len(s.app.otpCurrent) == 6 && len(s.app.otpNext) == 6 })

	// 2. Attach an encrypted binary payload, export it back, and verify byte equality.
	payload := []byte("synthetic encrypted attachment payload 123456")
	s.app.attachSource(s.app.current(), "sample.txt", func() (io.ReadCloser, uint64, error) {
		return io.NopCloser(bytes.NewReader(payload)), uint64(len(payload)), nil
	})
	s.waitUntil("attachment added", func() bool { return !s.app.busy && len(s.app.current().Attachments) == 1 })
	blobHex := s.app.current().Attachments[0]

	exportPath := filepath.Join(t.TempDir(), "exported.txt")
	s.app.exportAttachmentTo(blobHex, exportPath)
	s.waitUntil("attachment exported", func() bool { return !s.app.busy && s.app.status != "" })
	got, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("read exported attachment: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("exported attachment mismatch: got %q, want %q", got, payload)
	}

	// 3. Remove attachment reference.
	s.app.removeAttachment(s.app.current(), blobHex)
	s.waitUntil("attachment removed", func() bool { return !s.app.busy && len(s.app.current().Attachments) == 0 })
}
