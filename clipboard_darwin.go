//go:build cgo

package main

/*
#cgo LDFLAGS: -framework AppKit -framework Foundation
#include <stdlib.h>
int b3_pasteboard_write(const void *text, size_t size, const void *token);
int b3_pasteboard_clear(const void *token);
void *b3_pasteboard_image(size_t *size);
void *b3_acceptance_board_create(void);
void b3_acceptance_board_release(void *handle);
int b3_acceptance_board_write(void *handle, const void *text, size_t size, const void *token);
int b3_acceptance_board_clear(void *handle, const void *token);
int b3_acceptance_board_matches(void *handle, const char *expected);
int b3_acceptance_board_has_concealed(void *handle);
void *b3_acceptance_board_read_image(void *handle, size_t *size);
int b3_acceptance_board_set_png(void *handle, const void *bytes, size_t size);
int b3_acceptance_board_replace(void *handle, const char *replacement);
*/
import "C"

import (
	"bytes"
	"crypto/rand"
	"errors"
	"unsafe"
)

const protectedClipboardOwnership = true

func writeSecretClipboard(text string) ([16]byte, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return token, err
	}
	if C.b3_pasteboard_write(unsafe.Pointer(unsafe.StringData(text)), C.size_t(len(text)), unsafe.Pointer(&token)) == 0 {
		return [16]byte{}, errors.New("macOS 剪贴板写入失败")
	}
	return token, nil
}

func clearClipboardIfOwned(token [16]byte, _ string) (cleared bool, busy bool) {
	if token == ([16]byte{}) {
		return false, false
	}
	result := C.b3_pasteboard_clear(unsafe.Pointer(&token))
	return result == 1, result == -1
}

func readClipboardImage() ([]byte, error) {
	var size C.size_t
	image := C.b3_pasteboard_image(&size)
	return readMacPasteboardImage(image, int(size))
}

func readMacPasteboardImage(image unsafe.Pointer, size int) ([]byte, error) {
	if image == nil {
		return nil, errors.New("没有可用的 PNG、JPEG 或 TIFF 剪贴板图片，或图片超过 16 MiB")
	}
	raw := unsafe.Slice((*byte)(image), size)
	result := bytes.Clone(raw)
	clear(raw)
	C.free(image)
	return result, nil
}

type isolatedMacPasteboard struct {
	handle unsafe.Pointer
}

func newIsolatedMacPasteboard() *isolatedMacPasteboard {
	h := C.b3_acceptance_board_create()
	if h == nil {
		return nil
	}
	return &isolatedMacPasteboard{handle: h}
}

func (b *isolatedMacPasteboard) close() {
	if b != nil && b.handle != nil {
		C.b3_acceptance_board_release(b.handle)
		b.handle = nil
	}
}

func (b *isolatedMacPasteboard) writeSecret(text string, token [16]byte) bool {
	return C.b3_acceptance_board_write(b.handle, unsafe.Pointer(unsafe.StringData(text)), C.size_t(len(text)), unsafe.Pointer(&token)) != 0
}

func (b *isolatedMacPasteboard) clearIfOwned(token [16]byte) int {
	return int(C.b3_acceptance_board_clear(b.handle, unsafe.Pointer(&token)))
}

func (b *isolatedMacPasteboard) matchesText(expected string) bool {
	c := C.CString(expected)
	defer C.free(unsafe.Pointer(c))
	return C.b3_acceptance_board_matches(b.handle, c) != 0
}

func (b *isolatedMacPasteboard) isEmpty() bool {
	return C.b3_acceptance_board_matches(b.handle, nil) != 0
}

func (b *isolatedMacPasteboard) hasConcealedAndOwner() bool {
	return C.b3_acceptance_board_has_concealed(b.handle) != 0
}

func (b *isolatedMacPasteboard) replacePlain(text string) bool {
	c := C.CString(text)
	defer C.free(unsafe.Pointer(c))
	return C.b3_acceptance_board_replace(b.handle, c) != 0
}

func (b *isolatedMacPasteboard) setPNG(png []byte) bool {
	if len(png) == 0 {
		return C.b3_acceptance_board_set_png(b.handle, nil, 0) != 0
	}
	return C.b3_acceptance_board_set_png(b.handle, unsafe.Pointer(&png[0]), C.size_t(len(png))) != 0
}

func (b *isolatedMacPasteboard) readImage() ([]byte, error) {
	var size C.size_t
	ptr := C.b3_acceptance_board_read_image(b.handle, &size)
	return readMacPasteboardImage(ptr, int(size))
}
