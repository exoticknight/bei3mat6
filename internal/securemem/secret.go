//go:build cgo && (windows || linux || darwin)

// Package securemem owns explicit, locked, off-heap secret lifetimes.
// Callbacks must not retain the borrowed slice or convert it to a string.
package securemem

/*
#cgo CFLAGS: -DSODIUM_STATIC
#cgo windows LDFLAGS: -l:libsodium.a -lcrypt32
#cgo linux pkg-config: libsodium
#cgo darwin,!b3_static_sodium pkg-config: libsodium
#include <sodium.h>
#ifdef _WIN32
#include <windows.h>
#include <dpapi.h>
#endif
static int seal_memory(void *p, size_t n, int decrypt) {
#ifdef _WIN32
  if (decrypt) return CryptUnprotectMemory(p,(DWORD)n,CRYPTPROTECTMEMORY_SAME_PROCESS) != 0;
  return CryptProtectMemory(p,(DWORD)n,CRYPTPROTECTMEMORY_SAME_PROCESS) != 0;
#else
  return 1;
#endif
}
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

var ErrUnavailable = errors.New("required secure memory protection unavailable")
var ErrClosed = errors.New("secret memory closed")
var initOnce sync.Once
var initOK bool

type Secret struct {
	mu   sync.Mutex
	ptr  unsafe.Pointer
	size int
}

// New copies source into locked guarded memory. The caller remains responsible
// for clearing source. Windows idle storage additionally uses same-process DPAPI.
func New(source []byte) (*Secret, error) {
	if len(source) == 0 || len(source) > 1<<20 || len(source)%16 != 0 {
		return nil, ErrUnavailable
	}
	initOnce.Do(func() { initOK = C.sodium_init() >= 0 })
	if !initOK {
		return nil, ErrUnavailable
	}
	p := C.sodium_malloc(C.size_t(len(source)))
	if p == nil {
		return nil, ErrUnavailable
	}
	if C.sodium_mlock(p, C.size_t(len(source))) != 0 {
		C.sodium_free(p)
		return nil, ErrUnavailable
	}
	copy(unsafe.Slice((*byte)(p), len(source)), source)
	if C.seal_memory(p, C.size_t(len(source)), 0) != 1 || C.sodium_mprotect_noaccess(p) != 0 {
		C.sodium_free(p)
		return nil, ErrUnavailable
	}
	return &Secret{ptr: p, size: len(source)}, nil
}

func (s *Secret) WithBytes(fn func([]byte) error) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ptr == nil {
		return ErrClosed
	}
	if C.sodium_mprotect_readwrite(s.ptr) != 0 {
		return ErrUnavailable
	}
	if C.seal_memory(s.ptr, C.size_t(s.size), 1) != 1 {
		s.free()
		return ErrUnavailable
	}
	defer func() {
		if C.seal_memory(s.ptr, C.size_t(s.size), 0) != 1 || C.sodium_mprotect_noaccess(s.ptr) != 0 {
			s.free()
			err = errors.Join(err, ErrUnavailable)
		}
	}()
	return fn(unsafe.Slice((*byte)(s.ptr), s.size))
}
func (s *Secret) free() {
	if s.ptr != nil {
		C.sodium_free(s.ptr)
		s.ptr = nil
	}
}
func (s *Secret) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.free()
}
