//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// markExportedAttachmentUntrusted attaches a Windows Mark-of-the-Web (ZoneId=3)
// alternate data stream to exported attachments so the OS treats them as untrusted.
func markExportedAttachmentUntrusted(path string) error {
	return os.WriteFile(path+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0o600)
}

func checkAttachmentExportMarker(path string) error {
	data, err := os.ReadFile(path + ":Zone.Identifier")
	if err != nil {
		return err
	}
	if !bytes.Contains(data, []byte("ZoneId=3\r\n")) {
		return errors.New("attachment export lacks the expected Internet zone marker")
	}
	return nil
}

// MoveFile publishes the complete file and its streams without replacing a target.
func publishAttachment(tmp, dst string) error {
	from, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	return windows.MoveFile(from, to)
}
