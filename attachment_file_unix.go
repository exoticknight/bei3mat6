//go:build darwin || linux

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func openAttachmentInput(path string) (*os.File, error) {
	// A FIFO swapped in after Stat must not block the session's UI thread.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
