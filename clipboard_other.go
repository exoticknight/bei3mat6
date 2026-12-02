//go:build !windows && !darwin

package main

import (
	"crypto/rand"

	"github.com/egoist/mygo"
)

const protectedClipboardOwnership = false

func writeSecretClipboard(text string) ([16]byte, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return token, err
	}
	mygo.Clipboard.WriteText(text)
	return token, nil
}

func clearClipboardIfOwned(token [16]byte, expected string) (cleared bool, busy bool) {
	if token == ([16]byte{}) || expected == "" {
		return false, false
	}
	if mygo.Clipboard.ReadText() == expected {
		mygo.Clipboard.Clear()
		return true, false
	}
	return false, false
}
