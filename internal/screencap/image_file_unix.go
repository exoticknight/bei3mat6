//go:build darwin || (linux && (amd64 || arm64))

package screencap

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func readPNG(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("capture source is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > MaxBytes {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxBytes+1))
	if err != nil || len(data) == 0 || len(data) > MaxBytes {
		clear(data)
		if err != nil {
			return nil, err
		}
		return nil, ErrTooLarge
	}
	return data, nil
}
