//go:build cgo

package main

/*
#cgo LDFLAGS: -framework AppKit -framework Foundation
#include <stdlib.h>
int b3_pasteboard_write(const void *text, size_t size, const void *token);
int b3_pasteboard_clear(const void *token);
void *b3_pasteboard_image(size_t *size);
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
