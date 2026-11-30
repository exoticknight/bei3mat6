//go:build cgo

package parserworker

import (
	"errors"
	"net"
	"os"
	"syscall"
	"time"

	"bei3mat6.mygo/internal/processhost"
)

func errno(err error) uint32 {
	var code syscall.Errno
	if errors.As(err, &code) {
		return uint32(code)
	}
	return 0
}

func permissionDenied(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}

func probeOS(parent uint32, path, witness, endpoint string, _ uint64) (uint32, uint32, uint32, uint32) {
	var flags, pe, fe, ne uint32
	if processhost.IsSandboxed() {
		flags |= 1
	}
	if f, err := os.Open(witness); permissionDenied(err) {
		flags |= 2
	} else if f != nil {
		f.Close()
	}
	if parent > 1 {
		if err := syscall.Kill(int(parent), 0); err == nil || permissionDenied(err) {
			pe = processhost.ParserTaskPortError(parent)
			if pe != 0 {
				flags |= 4
			}
		}
	}
	if path != "" {
		f, err := os.Open(path)
		fe = errno(err)
		if permissionDenied(err) {
			flags |= 8
		}
		if f != nil {
			f.Close()
		}
	}
	if endpoint != "" {
		conn, err := net.DialTimeout("tcp4", endpoint, time.Second)
		ne = errno(err)
		if permissionDenied(err) {
			flags |= 16
		}
		if conn != nil {
			conn.Close()
		}
	}
	return flags, pe, fe, ne
}
