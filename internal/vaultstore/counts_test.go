package vaultstore

import (
	"bytes"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

func TestAggregateCountsAndStableSystemIDs(t *testing.T) {
	s, path := mustCreate(t)
	systems := s.SystemIDs()
	if !systems.valid(s.root.object) || s.Counts() != (Counts{}) {
		t.Fatal("initial root fields")
	}
	if err := s.PutRecord(id(1, 2, 3), f.SettingsRecord, []byte("fixture"), s.Revision(), id(220, 1, 1)); err == nil {
		t.Fatal("unbound settings ID accepted")
	}
	if err := s.PutEntry(systems.Settings, []byte("fixture summary"), []byte("fixture"), s.Revision(), id(220, 1, 2)); err == nil {
		t.Fatal("reserved ID repurposed")
	}
	if err := s.PutRecord(systems.Settings, f.SettingsRecord, []byte("fixture"), s.Revision(), id(220, 1, 3)); err != nil {
		t.Fatal(err)
	}
	blob := id(1, 2, 3)
	if err := s.PutBlob(blob, bytes.NewReader([]byte{1, 2}), 2, s.Revision(), id(220, 1, 4)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutBlob(blob, bytes.NewReader(nil), 0, s.Revision(), id(220, 1, 5)); err != nil {
		t.Fatal(err)
	}
	if s.Counts() != (Counts{Settings: 1, Blobs: 1}) {
		t.Fatal("replacement counters", s.Counts())
	}
	if err := s.Delete(blob, s.Revision(), id(220, 1, 6)); err != nil {
		t.Fatal(err)
	}
	if s.Counts() != (Counts{Settings: 1}) {
		t.Fatal("deletion counters", s.Counts())
	}
	if err := s.Verify(); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = unlock(t, path, password, true)
	if s.SystemIDs() != systems || s.Counts() != (Counts{Settings: 1}) {
		t.Fatal("root fields did not persist")
	}
	// Simulate an authenticated producer bug, not an unauthenticated attacker:
	// rewrite only a forged aggregate, keeping all actual child objects unchanged.
	w, err := s.writer(s.c, s.h.identity.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	root := s.root
	root.counts.Entries++
	r, err := w.node(root)
	if err != nil {
		t.Fatal(err)
	}
	h := s.h
	h.root = r
	h.end, err = w.finish()
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyGraph(s.d, s.c, h, r); err == nil {
		t.Fatal("full verify trusted declared counts instead of recomputing")
	}
}
