//go:build !windows

package main

import "os"

func publishAttachment(tmp, dst string) error { return os.Link(tmp, dst) }
