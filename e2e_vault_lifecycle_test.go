//go:build windows || (darwin && b3_business_test)

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestE2E_VaultLifecycle(t *testing.T) {
	worker := buildGUIWorkers(t)
	s := newE2ESession(t, worker)

	vaultPath := filepath.Join(t.TempDir(), "lifecycle.b3vault")
	pw1 := "Synthetic-Master-Pass-01!"
	pw2 := "Synthetic-Master-Pass-02!"
	pw3 := "Synthetic-Master-Pass-03!"

	// 1. Create a new v1 vault and verify empty unlocked state.
	s.createVault(vaultPath, pw1)
	if len(s.app.entries) != 0 {
		t.Fatalf("expected empty new vault, got %d entries", len(s.app.entries))
	}

	// 2. Lock and reject wrong password on unlock.
	s.app.finish("lock")
	if s.app.ready || s.app.worker != nil {
		t.Fatal("expected session and worker cleared on lock")
	}
	s.app.path = vaultPath
	s.app.masterPassword = "Wrong-Password-12345!"
	s.app.unlock()
	s.waitUntil("wrong password rejected", func() bool { return !s.app.busy && s.app.status != "" })
	if s.app.ready {
		t.Fatal("vault must not unlock with wrong password")
	}

	// 3. Unlock with correct password and rotate master password.
	s.unlockVault(vaultPath, pw1)
	s.app.toolAction = "password"
	s.app.toolPassword = pw1
	s.app.toolNew = pw2
	s.app.toolConfirm = pw2
	s.app.runDataOperation()
	s.waitUntil("master password rotated", func() bool { return !s.app.busy && s.app.toolCompleted })

	// 4. Enable recovery code and confirm it is returned once.
	s.app.chooseTool("recovery-on")
	s.app.toolPassword = pw2
	s.app.recoveryConsent = true
	s.app.runDataOperation()
	s.waitUntil("recovery code generated", func() bool { return !s.app.busy && s.app.toolCode != "" })
	recoveryCode := s.app.toolCode
	if strings.TrimSpace(recoveryCode) == "" {
		t.Fatal("expected non-empty recovery code")
	}

	// 5. Lock and reset master password using the recovery code.
	s.app.finish("lock")
	s.app.recoveryMode = true
	s.app.path = vaultPath
	s.app.toolCode = recoveryCode
	s.app.masterPassword = pw3
	s.app.confirmation = pw3
	s.app.unlock()
	s.waitUntil("vault recovered with new master password", func() bool { return s.app.ready && !s.app.busy })

	// 6. Lock and verify the new password unlocks cleanly.
	s.app.finish("lock")
	s.unlockVault(vaultPath, pw3)
}
