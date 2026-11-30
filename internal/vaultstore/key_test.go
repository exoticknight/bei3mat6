package vaultstore

import (
	"bei3mat6.mygo/internal/securemem"
	f "bei3mat6.mygo/internal/vaultformat"
	"errors"
	"reflect"
	"testing"
)

// Test-only snapshots preserve the original key-value revocation assertions;
// comparing secure-buffer pointers would not prove cryptographic rotation.
func snapshotTestKey(t *testing.T, s *Store) (out f.RootKey) {
	t.Helper()
	if err := s.withKey(func(k *f.RootKey) error { out = *k; return nil }); err != nil {
		t.Fatal(err)
	}
	return
}

func TestStoreAndCipherShareOneProtectedRoot(t *testing.T) {
	s, _ := mustCreate(t)
	if reflect.ValueOf(s.c).Elem().FieldByName("key").Pointer() != reflect.ValueOf(s.key).Pointer() {
		t.Fatal("cipher retained a second root")
	}
	k := s.key
	s.c.Close()
	if err := k.WithBytes(func([]byte) error { return nil }); err != nil {
		t.Fatal("borrower destroyed owned root", err)
	}
	s.Close()
	if err := k.WithBytes(func([]byte) error { return nil }); !errors.Is(err, securemem.ErrClosed) {
		t.Fatal("owner close left root accessible", err)
	}
}
