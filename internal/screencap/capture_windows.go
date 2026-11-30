package screencap

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/png"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32             = windows.NewLazySystemDLL("user32.dll")
	gdi32              = windows.NewLazySystemDLL("gdi32.dll")
	dwmapi             = windows.NewLazySystemDLL("dwmapi.dll")
	kernel32           = windows.NewLazySystemDLL("kernel32.dll")
	threadDPI          = user32.NewProc("SetThreadDpiAwarenessContext")
	systemMetric       = user32.NewProc("GetSystemMetrics")
	loadCursor         = user32.NewProc("LoadCursorW")
	registerClass      = user32.NewProc("RegisterClassExW")
	unregisterClass    = user32.NewProc("UnregisterClassW")
	createWindow       = user32.NewProc("CreateWindowExW")
	destroyWindow      = user32.NewProc("DestroyWindow")
	windowProc         = user32.NewProc("DefWindowProcW")
	showWindow         = user32.NewProc("ShowWindow")
	foregroundWindow   = user32.NewProc("SetForegroundWindow")
	windowAlpha        = user32.NewProc("SetLayeredWindowAttributes")
	captureMouse       = user32.NewProc("SetCapture")
	releaseMouse       = user32.NewProc("ReleaseCapture")
	invalidate         = user32.NewProc("InvalidateRect")
	beginPaint         = user32.NewProc("BeginPaint")
	endPaint           = user32.NewProc("EndPaint")
	getClientRect      = user32.NewProc("GetClientRect")
	fillRect           = user32.NewProc("FillRect")
	focusRect          = user32.NewProc("DrawFocusRect")
	peekMessage        = user32.NewProc("PeekMessageW")
	translateMessage   = user32.NewProc("TranslateMessage")
	dispatchMessage    = user32.NewProc("DispatchMessageW")
	getDC              = user32.NewProc("GetDC")
	releaseDC          = user32.NewProc("ReleaseDC")
	getStockObject     = gdi32.NewProc("GetStockObject")
	createCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	deleteDC           = gdi32.NewProc("DeleteDC")
	createDIBSection   = gdi32.NewProc("CreateDIBSection")
	deleteObject       = gdi32.NewProc("DeleteObject")
	selectObject       = gdi32.NewProc("SelectObject")
	bitBlt             = gdi32.NewProc("BitBlt")
	gdiFlush           = gdi32.NewProc("GdiFlush")
	dwmFlush           = dwmapi.NewProc("DwmFlush")
	moduleHandle       = kernel32.NewProc("GetModuleHandleW")
)

type winPoint struct{ X, Y int32 }
type winRect struct{ Left, Top, Right, Bottom int32 }
type winMessage struct {
	Window         uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	Point          winPoint
	Private        uint32
}
type winClass struct {
	Size, Style                                                   uint32
	Proc                                                          uintptr
	ClassExtra, WindowExtra                                       int32
	Instance, Icon, Cursor, Brush, MenuName, ClassName, SmallIcon uintptr
}
type winPaint struct {
	DC                   uintptr
	Erase                int32
	Rect                 winRect
	Restore, Incremental int32
	Reserved             [32]byte
}
type dibHeader struct {
	Size                             uint32
	Width, Height                    int32
	Planes, Bits                     uint16
	Compression, ImageSize           uint32
	XPixelsPerMeter, YPixelsPerMeter int32
	ColorsUsed, ImportantColors      uint32
}

type windowsSelection struct {
	desktop             image.Rectangle
	first, last, cursor image.Point
	dragging, done      bool
	err                 error
}

var activeSelection atomic.Pointer[windowsSelection]
var selectionProc = windows.NewCallback(windowsSelectionProc)

func Capture(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state := &windowsSelection{}
	if !activeSelection.CompareAndSwap(nil, state) {
		return nil, fmt.Errorf("another screen selection is active")
	}
	defer activeSelection.Store(nil)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := threadDPI.Find(); err != nil {
		return nil, ErrUnavailable
	}
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 gives display and mouse
	// coordinates a common physical-pixel space, including negative origins.
	previous, _, err := threadDPI.Call(^uintptr(3))
	if previous == 0 {
		return nil, fmt.Errorf("set screen selection DPI awareness: %w", err)
	}
	defer threadDPI.Call(previous)

	metric := func(index uint32) int {
		value, _, _ := systemMetric.Call(uintptr(index))
		return int(int32(value))
	}
	x, y, width, height := metric(76), metric(77), metric(78), metric(79)
	if width <= 0 || height <= 0 {
		return nil, ErrUnavailable
	}
	state.desktop = image.Rect(x, y, x+width, y+height)

	name, err := windows.UTF16PtrFromString("Bei3mat6.ScreenSelection")
	if err != nil {
		return nil, err
	}
	instance, _, _ := moduleHandle.Call(0)
	cursor, _, _ := loadCursor.Call(0, 32515) // IDC_CROSS
	class := winClass{
		Proc: selectionProc, Instance: instance, Cursor: cursor, ClassName: uintptr(unsafe.Pointer(name)),
	}
	class.Size = uint32(unsafe.Sizeof(class))
	registered, _, err := registerClass.Call(uintptr(unsafe.Pointer(&class)))
	if registered == 0 {
		return nil, fmt.Errorf("register screen selection window: %w", err)
	}
	defer func() {
		unregisterClass.Call(uintptr(unsafe.Pointer(name)), instance)
		runtime.KeepAlive(name)
	}()

	const (
		wsExLayered    = 0x80000
		wsExTopmost    = 0x8
		wsExToolWindow = 0x80
		wsPopup        = 0x80000000
	)
	win, _, err := createWindow.Call(wsExLayered|wsExTopmost|wsExToolWindow, uintptr(unsafe.Pointer(name)), 0, wsPopup,
		uintptr(x), uintptr(y), uintptr(width), uintptr(height), 0, 0, instance, 0)
	if win == 0 {
		return nil, fmt.Errorf("create screen selection window: %w", err)
	}
	defer destroyWindow.Call(win)

	const lwaAlpha = 2
	if ok, _, err := windowAlpha.Call(win, 0, 104, lwaAlpha); ok == 0 {
		return nil, fmt.Errorf("set screen selection transparency: %w", err)
	}
	showWindow.Call(win, 5) // SW_SHOW
	if ok, _, _ := foregroundWindow.Call(win); ok == 0 {
		return nil, fmt.Errorf("could not focus screen selection")
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for !state.done {
		var msg winMessage
		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			queued, _, _ := peekMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1)
			if queued == 0 || state.done {
				break
			}
			if msg.Message == 0x12 { // WM_QUIT
				return nil, ErrCanceled
			}
			state.cursor = image.Pt(int(msg.Point.X), int(msg.Point.Y))
			translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
		}
		if !state.done {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-tick.C:
			}
		}
	}
	if state.err != nil {
		return nil, state.err
	}
	r := state.region()
	if err := CheckSize(r.Size()); err != nil {
		return nil, err
	}

	showWindow.Call(win, 0) // SW_HIDE
	// Wait for removal of the overlay before reading the screen DC.
	if result, _, _ := dwmFlush.Call(); int32(result) < 0 {
		return nil, fmt.Errorf("desktop compositor could not finalize the selection")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return captureWindowsPixels(r)
}

func (s *windowsSelection) region() image.Rectangle {
	return image.Rect(s.first.X, s.first.Y, s.last.X, s.last.Y).Intersect(s.desktop)
}

func windowsSelectionProc(win uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	s := activeSelection.Load()
	if s == nil {
		result, _, _ := windowProc.Call(win, uintptr(msg), wParam, lParam)
		return result
	}
	switch msg {
	case 0x0201: // WM_LBUTTONDOWN
		s.first, s.last, s.dragging = s.cursor, s.cursor, true
		captureMouse.Call(win)
		return 0
	case 0x0200: // WM_MOUSEMOVE
		if s.dragging {
			s.last = s.cursor
			invalidate.Call(win, 0, 0)
		}
		return 0
	case 0x0202: // WM_LBUTTONUP
		if s.dragging {
			s.last = s.cursor
			s.done, s.dragging = true, false
			releaseMouse.Call()
		}
		return 0
	case 0x0100: // WM_KEYDOWN
		if wParam == 27 { // VK_ESCAPE
			s.done, s.err = true, ErrCanceled
		}
		return 0
	case 0x0010, 0x001f, 0x0008, 0x007e, 0x0204: // WM_CLOSE, WM_CANCELMODE, WM_KILLFOCUS, WM_DISPLAYCHANGE, WM_RBUTTONDOWN
		if !s.done {
			s.done, s.err = true, ErrCanceled
		}
		return 0
	case 0x0215: // WM_CAPTURECHANGED
		if s.dragging {
			s.done, s.err = true, ErrCanceled
		}
		return 0
	case 0x000f: // WM_PAINT
		var paint winPaint
		dc, _, _ := beginPaint.Call(win, uintptr(unsafe.Pointer(&paint)))
		if dc != 0 {
			var client winRect
			getClientRect.Call(win, uintptr(unsafe.Pointer(&client)))
			brush, _, _ := getStockObject.Call(4) // BLACK_BRUSH
			fillRect.Call(dc, uintptr(unsafe.Pointer(&client)), brush)
			r := s.region().Sub(s.desktop.Min)
			if !r.Empty() && s.dragging {
				rect := winRect{int32(r.Min.X), int32(r.Min.Y), int32(r.Max.X), int32(r.Max.Y)}
				focusRect.Call(dc, uintptr(unsafe.Pointer(&rect)))
			}
		}
		endPaint.Call(win, uintptr(unsafe.Pointer(&paint)))
		return 0
	}
	result, _, _ := windowProc.Call(win, uintptr(msg), wParam, lParam)
	return result
}

func captureWindowsPixels(r image.Rectangle) ([]byte, error) {
	screen, _, err := getDC.Call(0)
	if screen == 0 {
		return nil, fmt.Errorf("open desktop for screenshot: %w", err)
	}
	defer releaseDC.Call(0, screen)
	dc, _, err := createCompatibleDC.Call(screen)
	if dc == 0 {
		return nil, fmt.Errorf("create screenshot context: %w", err)
	}
	defer deleteDC.Call(dc)
	header := dibHeader{Width: int32(r.Dx()), Height: -int32(r.Dy()), Planes: 1, Bits: 32}
	header.Size = uint32(unsafe.Sizeof(header))
	var address unsafe.Pointer
	bitmap, _, err := createDIBSection.Call(screen, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&address)), 0, 0)
	if bitmap == 0 {
		return nil, fmt.Errorf("allocate screenshot bitmap: %w", err)
	}
	defer deleteObject.Call(bitmap)
	if address == nil {
		return nil, fmt.Errorf("no bitmap pixels")
	}
	old, _, err := selectObject.Call(dc, bitmap)
	if old == 0 || old == ^uintptr(0) {
		return nil, fmt.Errorf("select screenshot bitmap: %w", err)
	}
	defer selectObject.Call(dc, old)
	dib := unsafe.Slice((*byte)(address), 4*r.Dx()*r.Dy())
	defer clear(dib)
	const srccopyCaptureBlt = 0x40cc0020
	if ok, _, err := bitBlt.Call(dc, 0, 0, uintptr(r.Dx()), uintptr(r.Dy()), screen, uintptr(r.Min.X), uintptr(r.Min.Y), srccopyCaptureBlt); ok == 0 {
		return nil, fmt.Errorf("read screenshot pixels: %w", err)
	}
	gdiFlush.Call()
	for i := 0; i < len(dib); i += 4 {
		dib[i], dib[i+2], dib[i+3] = dib[i+2], dib[i], 255
	}
	pixels := &image.RGBA{Pix: dib, Stride: 4 * r.Dx(), Rect: image.Rectangle{Max: r.Size()}}
	var out bytes.Buffer
	if err := png.Encode(&out, pixels); err != nil {
		clear(out.Bytes())
		return nil, err
	}
	if out.Len() > MaxBytes {
		clear(out.Bytes())
		return nil, ErrTooLarge
	}
	return out.Bytes(), nil
}
