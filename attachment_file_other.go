//go:build !darwin && !linux

package main

import "os"

func openAttachmentInput(path string) (*os.File, error) { return os.Open(path) }
