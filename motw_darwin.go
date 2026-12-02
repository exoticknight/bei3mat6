package main

import (
	"errors"
	"strings"

	"bei3mat6.mygo/internal/quarantine"
	"golang.org/x/sys/unix"
)

func markExportedAttachmentUntrusted(path string) error { return quarantine.Mark(path) }

func checkAttachmentExportMarker(path string) error {
	var attribute [256]byte
	n, err := unix.Getxattr(path, "com.apple.quarantine", attribute[:])
	if err != nil {
		return err
	}
	fields := strings.Split(string(attribute[:n]), ";")
	if len(fields) != 4 || fields[0] != "0081" || fields[1] == "" || fields[2] != "bei3mat6" {
		return errors.New("attachment export lacks the expected quarantine marker")
	}
	return nil
}
