//go:build windows

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"runtime"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32Clip         = windows.NewLazySystemDLL("user32.dll")
	kernel32Clip       = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClipboard  = user32Clip.NewProc("OpenClipboard")
	procCloseClipboard = user32Clip.NewProc("CloseClipboard")
	procEmptyClipboard = user32Clip.NewProc("EmptyClipboard")
	procSetClipboard   = user32Clip.NewProc("SetClipboardData")
	procGetClipboard   = user32Clip.NewProc("GetClipboardData")
	procIsFormatAvail  = user32Clip.NewProc("IsClipboardFormatAvailable")
	procRegClipFormat  = user32Clip.NewProc("RegisterClipboardFormatW")
	procCreateClipWinW = user32Clip.NewProc("CreateWindowExW")
	procDestroyClipWin = user32Clip.NewProc("DestroyWindow")
	procGlobalAlloc    = kernel32Clip.NewProc("GlobalAlloc")
	procGlobalLock     = kernel32Clip.NewProc("GlobalLock")
	procGlobalUnlock   = kernel32Clip.NewProc("GlobalUnlock")
	procGlobalFree     = kernel32Clip.NewProc("GlobalFree")
	procGlobalSize     = kernel32Clip.NewProc("GlobalSize")
)

const (
	cfUnicodeText         = 13
	gmemMoveable          = 0x0002
	clipboardOwnerFormat  = "Bei3mat6.ClipboardOwnership.v1"
	maxClipboardReadBytes = 1 << 20
)

var secretClipboardExclusionFormats = []string{
	"ExcludeClipboardContentFromMonitorProcessing",
	"CanIncludeInClipboardHistory",
	"CanUploadToCloudClipboard",
}

func registerClipFormat(name string) (uint32, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	r, _, e := procRegClipFormat.Call(uintptr(unsafe.Pointer(p)))
	if r == 0 {
		return 0, e
	}
	return uint32(r), nil
}

func openClipboardWithRetry(owner uintptr) error {
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		r, _, e := procOpenClipboard.Call(owner)
		if r != 0 {
			return nil
		}
		if time.Now().After(deadline) {
			if e != nil && e != syscall.Errno(0) {
				return e
			}
			return errors.New("clipboard busy")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newClipboardOwner() uintptr {
	cls, err := windows.UTF16PtrFromString("STATIC")
	if err != nil {
		return 0
	}
	const hwndMessage = ^uintptr(2) // HWND_MESSAGE = (HWND)-3
	h, _, _ := procCreateClipWinW.Call(0, uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, 0, hwndMessage, 0, 0, 0)
	return h
}

func setClipboardBytes(format uint32, data []byte) error {
	h, _, e := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if h == 0 {
		return e
	}
	ptr, _, e := procGlobalLock.Call(h)
	if ptr == 0 {
		procGlobalFree.Call(h)
		return e
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(ptr)), len(data)), data)
	procGlobalUnlock.Call(h)
	r, _, e := procSetClipboard.Call(uintptr(format), h)
	if r == 0 {
		procGlobalFree.Call(h)
		return e
	}
	return nil
}

func readClipboardRaw(format uint32) ([]byte, bool) {
	h, _, _ := procGetClipboard.Call(uintptr(format))
	if h == 0 {
		return nil, false
	}
	size, _, _ := procGlobalSize.Call(h)
	if size == 0 {
		return nil, false
	}
	if size > maxClipboardReadBytes {
		size = maxClipboardReadBytes
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return nil, false
	}
	defer procGlobalUnlock.Call(h)
	out := make([]byte, size)
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(ptr)), size))
	return out, true
}

// writeSecretClipboard atomically publishes exclusion markers, a per-write
// ownership nonce, and UTF-16 text. If any step fails after EmptyClipboard,
// the clipboard is emptied again so unprotected plaintext is never left behind.
const protectedClipboardOwnership = true

func writeSecretClipboard(text string) ([16]byte, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return token, err
	}
	ownerFmt, err := registerClipFormat(clipboardOwnerFormat)
	if err != nil {
		return [16]byte{}, err
	}
	exclIDs := make([]uint32, len(secretClipboardExclusionFormats))
	for i, name := range secretClipboardExclusionFormats {
		id, err := registerClipFormat(name)
		if err != nil {
			return [16]byte{}, err
		}
		exclIDs[i] = id
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owner := newClipboardOwner()
	if owner != 0 {
		defer procDestroyClipWin.Call(owner)
	}
	if err := openClipboardWithRetry(owner); err != nil {
		return [16]byte{}, err
	}
	defer procCloseClipboard.Call()
	if r, _, e := procEmptyClipboard.Call(); r == 0 {
		return [16]byte{}, e
	}
	rollback := func(err error) ([16]byte, error) {
		procEmptyClipboard.Call()
		return [16]byte{}, err
	}
	var zero4 [4]byte
	for _, fmtID := range exclIDs {
		if err := setClipboardBytes(fmtID, zero4[:]); err != nil {
			return rollback(err)
		}
	}
	if err := setClipboardBytes(ownerFmt, token[:]); err != nil {
		return rollback(err)
	}
	u16 := utf16.Encode([]rune(text))
	u16 = append(u16, 0)
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&u16[0])), len(u16)*2)
	if err := setClipboardBytes(cfUnicodeText, raw); err != nil {
		return rollback(err)
	}
	return token, nil
}

func readSecretClipboard() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := openClipboardWithRetry(0); err != nil {
		return "", err
	}
	defer procCloseClipboard.Call()
	raw, ok := readClipboardRaw(cfUnicodeText)
	if !ok || len(raw) < 2 {
		return "", nil
	}
	units := unsafe.Slice((*uint16)(unsafe.Pointer(&raw[0])), len(raw)/2)
	n := 0
	for n < len(units) && units[n] != 0 {
		n++
	}
	return string(utf16.Decode(units[:n])), nil
}

// clearClipboardIfOwned clears the clipboard ONLY when our per-write ownership
// format matches token. Returns (cleared, busy): when busy is true, the caller
// should retain tracking state rather than silently dropping it.
func clearClipboardIfOwned(token [16]byte, _ string) (cleared bool, busy bool) {
	if token == ([16]byte{}) {
		return false, false
	}
	ownerFmt, err := registerClipFormat(clipboardOwnerFormat)
	if err != nil {
		return false, false
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owner := newClipboardOwner()
	if owner != 0 {
		defer procDestroyClipWin.Call(owner)
	}
	if err := openClipboardWithRetry(owner); err != nil {
		return false, true
	}
	defer procCloseClipboard.Call()
	raw, ok := readClipboardRaw(ownerFmt)
	if !ok || len(raw) < len(token) {
		return false, false
	}
	if subtle.ConstantTimeCompare(raw[:len(token)], token[:]) != 1 {
		return false, false
	}
	r, _, _ := procEmptyClipboard.Call()
	return r != 0, false
}

func clipboardHasExclusionMarkers() (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := openClipboardWithRetry(0); err != nil {
		return false, err
	}
	defer procCloseClipboard.Call()
	for _, name := range secretClipboardExclusionFormats {
		fmtID, err := registerClipFormat(name)
		if err != nil {
			return false, err
		}
		avail, _, _ := procIsFormatAvail.Call(uintptr(fmtID))
		if avail == 0 {
			return false, nil
		}
	}
	return true, nil
}
