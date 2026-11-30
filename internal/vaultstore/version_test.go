package vaultstore

import (
	"bytes"
	"errors"
	"os"
	"testing"

	f "bei3mat6.mygo/internal/vaultformat"
)

func TestOldFormatRejectedWithoutModifyingVault(t *testing.T) {
	s, path := mustCreate(t)
	key := snapshotTestKey(t, s)
	defer clear(key[:])
	identity := s.h.identity
	s.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{0, headB} {
		fields := append([]byte(nil), b[off:off+f.HeadFieldsSize]...)
		put16(fields, 8, 4)
		put16(fields, 10, 4)
		sealed, e := f.SealHead(key, identity, fields)
		if e != nil {
			t.Fatal(e)
		}
		copy(b[off:off+f.HeadSize], sealed)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(b)
	if _, err = Open(path, true); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for v4 vault, got %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("old-version vault bytes were modified on rejected open")
	}
}

func TestFutureFormatRejectedWithoutModifyingVault(t *testing.T) {
	s, path := mustCreate(t)
	key := snapshotTestKey(t, s)
	defer clear(key[:])
	identity := s.h.identity
	s.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{0, headB} {
		fields := append([]byte(nil), b[off:off+f.HeadFieldsSize]...)
		put16(fields, 8, 6)
		put16(fields, 10, 6)
		sealed, e := f.SealHead(key, identity, fields)
		if e != nil {
			t.Fatal(e)
		}
		copy(b[off:off+f.HeadSize], sealed)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(b)
	if _, err = Open(path, true); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for v6 vault, got %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("future-version vault bytes were modified on rejected open")
	}
}

func TestSecondWritableInstanceRejectedWithErrLocked(t *testing.T) {
	s, path := mustCreate(t)
	defer s.Close()
	if _, err := Open(path, true); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected ErrLocked for concurrent writable open, got %v", err)
	}
}
