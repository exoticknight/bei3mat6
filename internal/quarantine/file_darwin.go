// Package quarantine records provenance on newly exported macOS files.
package quarantine

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// Mark writes a quarantine record before the caller exposes plaintext.
func Mark(path string) error {
	value := fmt.Sprintf("0081;%x;bei3mat6;", time.Now().Unix())
	return unix.Setxattr(path, "com.apple.quarantine", []byte(value), unix.XATTR_NOFOLLOW)
}
