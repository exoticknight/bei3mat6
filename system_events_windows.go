//go:build windows

package main

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32Evt         = windows.NewLazySystemDLL("user32.dll")
	wtsapi32Evt       = windows.NewLazySystemDLL("wtsapi32.dll")
	procRegClassExW   = user32Evt.NewProc("RegisterClassExW")
	procCreateWinExW  = user32Evt.NewProc("CreateWindowExW")
	procDestroyWin    = user32Evt.NewProc("DestroyWindow")
	procDefWinProcW   = user32Evt.NewProc("DefWindowProcW")
	procGetMsgW       = user32Evt.NewProc("GetMessageW")
	procDispatchMsgW  = user32Evt.NewProc("DispatchMessageW")
	procPostMsgW      = user32Evt.NewProc("PostMessageW")
	procWTSRegNotif   = wtsapi32Evt.NewProc("WTSRegisterSessionNotification")
	procWTSUnregNotif = wtsapi32Evt.NewProc("WTSUnRegisterSessionNotification")
)

const (
	wmDestroy          = 0x0002
	wmClose            = 0x0010
	wmPowerBroadcast   = 0x0218
	wmWTSSessionChange = 0x02B1
	pbtAPMSuspend      = 0x0004
	wtsConsoleDisconn  = 0x0002
	wtsRemoteDisconn   = 0x0004
	wtsSessionLock     = 0x0007
	notifyForThisSess  = 0
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type winMsg struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

var (
	sysLockMu       sync.Mutex
	sysLockHandlers = map[windows.Handle]func(string){}
)

var sysLockWndProc = syscall.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmWTSSessionChange:
		reason := ""
		switch wParam {
		case wtsSessionLock:
			reason = "screen-lock"
		case wtsConsoleDisconn, wtsRemoteDisconn:
			reason = "session-disconnect"
		}
		if reason != "" {
			sysLockMu.Lock()
			fn := sysLockHandlers[windows.Handle(hwnd)]
			sysLockMu.Unlock()
			if fn != nil {
				fn(reason)
			}
		}
		return 0
	case wmPowerBroadcast:
		if wParam == pbtAPMSuspend {
			sysLockMu.Lock()
			fn := sysLockHandlers[windows.Handle(hwnd)]
			sysLockMu.Unlock()
			if fn != nil {
				fn("sleep")
			}
		}
		return 1
	case wmClose:
		procDestroyWin.Call(hwnd)
		return 0
	case wmDestroy:
		user32Evt.NewProc("PostQuitMessage").Call(0)
		return 0
	}
	r, _, _ := procDefWinProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
})

// startSystemLockWatcher listens for Windows session lock, disconnect, and
// power-suspend broadcasts on a dedicated hidden window thread and invokes
// onLock(reason). Fails explicitly if window creation or WTS registration fails.
func startSystemLockWatcher(onLock func(reason string)) (func(), error) {
	_, stop, err := startSystemLockWatcherWithHandle(onLock)
	return stop, err
}

func startSystemLockWatcherWithHandle(onLock func(reason string)) (windows.Handle, func(), error) {
	type startResult struct {
		hwnd windows.Handle
		err  error
	}
	ready := make(chan startResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		className, err := windows.UTF16PtrFromString("Bei3mat6SystemLockWatcher")
		if err != nil {
			ready <- startResult{err: err}
			return
		}
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   sysLockWndProc,
			lpszClassName: className,
		}
		procRegClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		hwnd, _, createErr := procCreateWinExW.Call(0, uintptr(unsafe.Pointer(className)), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
		if hwnd == 0 {
			if createErr == nil || createErr == syscall.Errno(0) {
				createErr = errors.New("create hidden lock watcher window failed")
			}
			ready <- startResult{err: createErr}
			return
		}
		h := windows.Handle(hwnd)
		sysLockMu.Lock()
		sysLockHandlers[h] = onLock
		sysLockMu.Unlock()
		r, _, regErr := procWTSRegNotif.Call(hwnd, notifyForThisSess)
		if r == 0 {
			sysLockMu.Lock()
			delete(sysLockHandlers, h)
			sysLockMu.Unlock()
			procDestroyWin.Call(hwnd)
			if regErr == nil || regErr == syscall.Errno(0) {
				regErr = errors.New("WTSRegisterSessionNotification failed")
			}
			ready <- startResult{err: fmt.Errorf("register WTS session notification: %w", regErr)}
			return
		}
		ready <- startResult{hwnd: h}
		var m winMsg
		for {
			r, _, _ := procGetMsgW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procDispatchMsgW.Call(uintptr(unsafe.Pointer(&m)))
		}
		procWTSUnregNotif.Call(hwnd)
		sysLockMu.Lock()
		delete(sysLockHandlers, h)
		sysLockMu.Unlock()
	}()
	res := <-ready
	if res.err != nil {
		return 0, func() {}, res.err
	}
	var once sync.Once
	return res.hwnd, func() {
		once.Do(func() {
			procPostMsgW.Call(uintptr(res.hwnd), wmClose, 0, 0)
			<-done
		})
	}, nil
}
