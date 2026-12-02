//go:build !cgo

package main

import "errors"

const protectedClipboardOwnership = false

func writeSecretClipboard(string) ([16]byte, error) {
	return [16]byte{}, errors.New("macOS 受保护剪贴板需要原生构建")
}

func clearClipboardIfOwned([16]byte, string) (bool, bool) { return false, false }
