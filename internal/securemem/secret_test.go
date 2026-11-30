//go:build cgo && (windows || linux || darwin)

package securemem

import (
	"bytes"
	"errors"
	"runtime/debug"
	"testing"
	"unsafe"
)

func requireNoAccess(t *testing.T, address unsafe.Pointer) {
	t.Helper()
	previous := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(previous)
	defer func() {
		fault, ok := recover().(interface{ Addr() uintptr })
		if !ok || fault.Addr() != uintptr(address) {
			t.Fatal("expected an access fault at the protected allocation")
		}
	}()
	value := *(*byte)(address)
	t.Errorf("protected memory was readable (synthetic marker matched: %t)", value == 37)
}

func TestProtectedLifetimeAndPanicRestoration(t *testing.T) {
	input := bytes.Repeat([]byte{37}, 32)
	defer clear(input)
	s, err := New(input)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	requireNoAccess(t, s.ptr)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("callback did not panic")
			}
		}()
		_ = s.WithBytes(func(b []byte) error {
			if !bytes.Equal(b, input) {
				t.Fatal("unseal mismatch")
			}
			panic("synthetic panic")
		})
	}()
	requireNoAccess(t, s.ptr)
	if err = s.WithBytes(func(b []byte) error {
		if !bytes.Equal(b, input) {
			t.Fatal("panic lost key")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	requireNoAccess(t, s.ptr)
	s.Close()
	if err = s.WithBytes(func([]byte) error { t.Fatal("closed secret exposed"); return nil }); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
