//go:build !windows && !darwin

package main

import "errors"

func markExportedAttachmentUntrusted(string) error { return nil }

func checkAttachmentExportMarker(string) error {
	return errors.New("attachment export markers are unavailable on this platform")
}
