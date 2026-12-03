//go:build windows || (darwin && b3_business_test)

package main

import (
	"path/filepath"
	"testing"

	"bei3mat6.mygo/internal/audit"
)

func TestE2E_SecurityAuditAndGenerator(t *testing.T) {
	worker := buildGUIWorkers(t)
	s := newE2ESession(t, worker)
	vaultPath := filepath.Join(t.TempDir(), "audit.b3vault")
	pw := "Synthetic-Audit-Pass-01!"
	s.createVault(vaultPath, pw)

	for _, title := range []string{"Weak A", "Weak B"} {
		s.app.add("login")
		e := s.app.current()
		e.Title = title
		e.Login.Username = "u@example.invalid"
		e.Login.Password = "123456"
		e.Login.URL = "http://insecure.example.invalid"
		s.app.touch(e)
		s.app.save()
		s.waitUntil("entry saved", func() bool { return !s.app.busy && !s.app.editing })
	}

	s.app.startAudit()
	s.waitUntil("audit completed", func() bool { return s.app.audit.done && !s.app.audit.running })
	if len(s.app.audit.findings) != 2 {
		t.Fatalf("expected 2 audit findings, got %d", len(s.app.audit.findings))
	}
	for _, f := range s.app.audit.findings {
		want := uint16(audit.FlagWeakPassword | audit.FlagReusedPassword | audit.FlagHTTPURL | audit.FlagMissing2FA)
		if f.Flags&want != want {
			t.Fatalf("unexpected audit flags: got %b, want all of %b", f.Flags, want)
		}
	}
}
