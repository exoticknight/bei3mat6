//go:build windows || (darwin && b3_business_test)

package main

import (
	"path/filepath"
	"testing"

	r "bei3mat6.mygo/internal/recordcodec"
	wire "bei3mat6.mygo/internal/workerwire"
)

func TestE2E_EntryWorkflows(t *testing.T) {
	worker := buildGUIWorkers(t)
	s := newE2ESession(t, worker)

	vaultPath := filepath.Join(t.TempDir(), "entries.b3vault")
	pw := "Synthetic-Entries-Pass-01!"
	s.createVault(vaultPath, pw)

	// 1. Create and save a login entry with custom fields, tags, and URL rules.
	s.app.add("login")
	login := s.app.current()
	login.Title = "GitHub Work"
	login.Login.Username = "dev@example.invalid"
	login.Login.Password = "Initial-Secret-99!"
	login.Login.URL = "https://github.com/login"
	login.Tags = []string{"work", "dev"}
	login.URLs = []r.URLRule{{Value: "https://github.com", Match: "base_domain"}}
	login.CustomFields = []r.CustomField{
		{ID: "00112233445566778899aabbccddeeff", Name: "PIN", Kind: "secret", Value: "4242"},
	}
	login.Notes = "Synthetic work account"
	s.app.touch(login)
	s.app.save()
	s.waitUntil("login saved", func() bool { return !s.app.busy && !s.app.editing && !s.app.dirty })

	// 2. Create a second entry (card) and link it.
	s.app.add("card")
	card := s.app.current()
	card.Title = "Team Card"
	card.Card.Issuer = "Synthetic Bank"
	card.Card.Holder = "Alex"
	card.Card.Number = "4111 1111 1111 1234"
	card.Card.Expiry = "12/30"
	card.Card.CVV = "123"
	card.Links = []string{login.ID}
	s.app.touch(card)
	s.app.save()
	s.waitUntil("card saved", func() bool { return !s.app.busy && !s.app.editing && !s.app.dirty })

	// 3. Edit login password to produce a history snapshot, then verify on-demand secret reveal after reopen.
	s.app.performNavigation("select:" + login.ID)
	s.waitUntil("login detail loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.app.beginEditing(s.app.current())
	s.app.current().Login.Password = "Rotated-Secret-2026!"
	s.app.current().keepSecrets &^= wire.SecretPassword
	s.app.touch(s.app.current())
	s.app.save()
	s.waitUntil("login updated", func() bool { return !s.app.busy && !s.app.editing })

	// 4. Reopen vault and verify summary-only load, tag search, and on-demand secret projection.
	s.app.finish("lock")
	s.unlockVault(vaultPath, pw)
	if len(s.app.entries) != 2 {
		t.Fatalf("expected 2 entries after reopen, got %d", len(s.app.entries))
	}
	s.app.performNavigation("query:dev")
	matched := 0
	for _, e := range s.app.entries {
		if s.app.matches(e) {
			matched++
		}
	}
	if matched != 1 {
		t.Fatalf("expected tag search 'dev' to match 1 entry, got %d", matched)
	}
	s.app.performNavigation("query:")
	s.app.performNavigation("select:" + login.ID)
	s.waitUntil("reopened login loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	if s.app.current().Login.Password != "" {
		t.Fatal("password must remain redacted until explicitly revealed")
	}
	s.app.fetchSecret(s.app.current(), "密码", false)
	s.waitUntil("password revealed on demand", func() bool { return s.app.revealed("密码") })
	if got := s.app.secretValues["密码"]; got != "Rotated-Secret-2026!" {
		t.Fatalf("revealed password = %q, want Rotated-Secret-2026!", got)
	}

	// 5. Archive, unarchive, move to trash, restore, and permanently delete card.
	findByID := func(id string) *entry {
		for _, e := range s.app.entries {
			if e.ID == id {
				return e
			}
		}
		return nil
	}
	s.app.performNavigation("select:" + card.ID)
	s.waitUntil("card loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.app.toggleArchive(s.app.current())
	s.waitUntil("card archived", func() bool { return !s.app.busy && findByID(card.ID) != nil && findByID(card.ID).Archived })
	s.app.performNavigation("filter:归档")
	s.app.performNavigation("select:" + card.ID)
	s.waitUntil("archived card loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.app.toggleArchive(s.app.current())
	s.waitUntil("card unarchived", func() bool { return !s.app.busy && findByID(card.ID) != nil && !findByID(card.ID).Archived })
	s.app.performNavigation("filter:全部条目")
	s.app.performNavigation("select:" + card.ID)
	s.waitUntil("active card loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.app.trashEntry(s.app.current())
	s.waitUntil("card trashed", func() bool { return !s.app.busy && findByID(card.ID) != nil && findByID(card.ID).TrashedAt > 0 })
	s.app.performNavigation("filter:回收站")
	s.app.performNavigation("select:" + card.ID)
	s.waitUntil("trashed card loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.app.restoreTrashedEntry(s.app.current())
	s.waitUntil("card restored", func() bool { return !s.app.busy && findByID(card.ID) != nil && findByID(card.ID).TrashedAt == 0 })
	s.app.performNavigation("filter:全部条目")
	s.app.performNavigation("select:" + card.ID)
	s.waitUntil("restored card loaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.app.trashEntry(s.app.current())
	s.waitUntil("card trashed again", func() bool { return !s.app.busy && findByID(card.ID) != nil && findByID(card.ID).TrashedAt > 0 })
	s.app.performNavigation("filter:回收站")
	s.app.performNavigation("select:" + card.ID)
	s.waitUntil("trashed card reloaded", func() bool { return s.app.current() != nil && !s.app.current().summaryOnly })
	s.app.confirmDelete = true
	s.app.deleteEntry(s.app.current())
	s.waitUntil("card permanently deleted", func() bool { return !s.app.busy && len(s.app.entries) == 1 })
}
