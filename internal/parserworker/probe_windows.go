//go:build windows

package parserworker

import (
	"errors"
	"net"
	"os"
	"syscall"
	"time"

	"bei3mat6.mygo/internal/processhost"
	"golang.org/x/sys/windows"
)

func errno(err error) uint32 {
	var e syscall.Errno
	if errors.As(err, &e) {
		return uint32(e)
	}
	return 0
}
func probeOS(parent uint32, path, witness, endpoint string, handle uint64) (uint32, uint32, uint32, uint32) {
	var flags, pe, fe, ne uint32
	if processhost.IsSandboxed() {
		flags |= 1
	}
	wf, we := os.Open(witness)
	if errors.Is(we, windows.ERROR_ACCESS_DENIED) {
		flags |= 2
	}
	if wf != nil {
		wf.Close()
	}
	denied := true
	for _, right := range []uint32{windows.PROCESS_VM_READ, windows.PROCESS_DUP_HANDLE, windows.WRITE_DAC, windows.PROCESS_VM_WRITE, windows.PROCESS_VM_OPERATION, windows.PROCESS_CREATE_THREAD} {
		h, err := windows.OpenProcess(right, false, parent)
		if err == nil {
			denied = false
			windows.CloseHandle(h)
		} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			denied = false
			pe = errno(err)
		} else {
			pe = errno(err)
		}
	}
	if denied {
		flags |= 4
	}
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			fe = errno(err)
			if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				flags |= 8
			}
		} else {
			f.Close()
		}
	}
	if endpoint != "" {
		var data windows.WSAData
		if err := windows.WSAStartup(0x202, &data); err != nil {
			return flags, pe, fe, errno(err)
		}
		defer windows.WSACleanup()
		conn, err := net.DialTimeout("tcp", endpoint, time.Second)
		if err != nil {
			ne = errno(err)
			if errors.Is(err, windows.WSAEACCES) {
				flags |= 16
			}
		} else {
			conn.Close()
		}
	}
	// Handle-table auditing is performed by the trusted parent. Invalid handle
	// calls inside AppContainer can raise STATUS_INVALID_HANDLE instead of return.
	return flags, pe, fe, ne
}
