//go:build cgo

package main

/*
#cgo CFLAGS: -fblocks
#cgo LDFLAGS: -framework ApplicationServices -framework CoreGraphics
#include <stdint.h>
#include <stdlib.h>
int b3_acceptance_control(uintptr_t handle, const char *name, const char *text, int query);
int b3_acceptance_control_frame(uintptr_t handle, const char *name, double *frame);
int b3_acceptance_generator_menu(void);
int b3_acceptance_capture_access(void);
int b3_acceptance_tray_generator(uintptr_t handle, double x, double y);
int b3_acceptance_tray_menu_observed(void);
void b3_acceptance_request_capture_access(void);
void b3_acceptance_request_input_access(void);
int b3_acceptance_capture_input(int action, double x, double y);
int b3_acceptance_click_control(uintptr_t handle, const char *name);
int b3_acceptance_replace_text(uintptr_t handle, const char *name, const char *text);
int b3_acceptance_check_box(uintptr_t handle, const char *name);
int b3_acceptance_press_popup(uintptr_t handle, const char *name);
void b3_acceptance_close_window(uintptr_t handle);
void b3_acceptance_command_save(uintptr_t handle);
void b3_acceptance_escape(uintptr_t handle);
void b3_acceptance_tab(uintptr_t handle, int reverse);
void b3_acceptance_make_key(uintptr_t handle);
void b3_acceptance_activate_key(uintptr_t handle);
void b3_acceptance_ignore_persistent_state(void);
char *b3_acceptance_focused_label(uintptr_t handle);
int b3_acceptance_compose_search(uintptr_t handle, int action);
int b3_acceptance_unlock_access(uintptr_t handle, const char *fixture, int action);
void b3_acceptance_cancel_file_sheet(uintptr_t handle, int mode);
int b3_acceptance_confirm_file(const char *button, const char *filename);
int b3_acceptance_file_press_attempted(void);
int b3_acceptance_file_button_observed(void);
uint64_t b3_acceptance_peak_footprint(int pid);
void b3_acceptance_post_workspace_sleep(void);
*/
import "C"

import (
	"fmt"
	"unsafe"

	"github.com/egoist/mygo"
)

func replaceNativeProofText(a *application, field, value string) bool {
	label, content := C.CString(field), C.CString(value)
	defer C.free(unsafe.Pointer(label))
	defer C.free(unsafe.Pointer(content))
	return C.b3_acceptance_replace_text(C.uintptr_t(a.win.NativeHandle()), label, content) != 0
}

func pressNativeProofCheckbox(a *application, field string) bool {
	label := C.CString(field)
	defer C.free(unsafe.Pointer(label))
	return C.b3_acceptance_check_box(C.uintptr_t(a.win.NativeHandle()), label) != 0
}

func pressNativeProofPopup(a *application, field string) bool {
	label := C.CString(field)
	defer C.free(unsafe.Pointer(label))
	return C.b3_acceptance_press_popup(C.uintptr_t(a.win.NativeHandle()), label) != 0
}

func checkNativeWindowAndSave(a *application) error {
	before := a.win.Bounds()
	a.win.SetBounds(mygo.Rectangle{X: before.X, Y: before.Y, Width: 760, Height: 650})
	if bounds := a.win.Bounds(); bounds.Width != 760 || bounds.Height != 650 {
		return fmt.Errorf("unexpected native minimum window bounds: %v", bounds)
	}
	a.win.SetBounds(before)
	if bounds := a.win.Bounds(); bounds.Width != before.Width || bounds.Height != before.Height {
		return fmt.Errorf("unexpected native restored window bounds: %v", bounds)
	}
	if !a.dirty || len(a.entries) != 5 {
		return fmt.Errorf("native window resize lost seeded edits")
	}
	C.b3_acceptance_command_save(C.uintptr_t(a.win.NativeHandle()))
	return nil
}

func startNativeFilePanelCheck(a *application, save bool) {
	a.creating = save
	var mode C.int
	if save {
		mode = 1
	}
	C.b3_acceptance_cancel_file_sheet(C.uintptr_t(a.win.NativeHandle()), mode)
	a.pickPath()
}

func cancelNativeWelcomeSavePanel(a *application) {
	C.b3_acceptance_cancel_file_sheet(C.uintptr_t(a.win.NativeHandle()), 1)
}

func sendNativeEscapeForCheck(a *application) {
	C.b3_acceptance_escape(C.uintptr_t(a.win.NativeHandle()))
}

func cancelNativeAttachmentExportPanel(a *application) {
	C.b3_acceptance_cancel_file_sheet(C.uintptr_t(a.win.NativeHandle()), 4)
}

func cancelNativeExportPanel(a *application) {
	C.b3_acceptance_cancel_file_sheet(C.uintptr_t(a.win.NativeHandle()), 3)
}

func startNativeQRPanelCheck(a *application, current *entry) {
	C.b3_acceptance_cancel_file_sheet(C.uintptr_t(a.win.NativeHandle()), 2)
	a.pickQRImageForTOTP(current)
}

func startNativeFileConfirmation(button, filename string) bool {
	label := C.CString(button)
	name := C.CString(filename)
	defer C.free(unsafe.Pointer(label))
	defer C.free(unsafe.Pointer(name))
	return C.b3_acceptance_confirm_file(label, name) != 0
}

func nativeFilePressAttempted() bool { return C.b3_acceptance_file_press_attempted() != 0 }

func nativeComposeSearch(a *application, step int) bool {
	return C.b3_acceptance_compose_search(C.uintptr_t(a.win.NativeHandle()), C.int(step)) != 0
}

func nativeUnlockAccess(a *application, fixture string, step int) int {
	password := C.CString(fixture)
	defer C.free(unsafe.Pointer(password))
	return int(C.b3_acceptance_unlock_access(C.uintptr_t(a.win.NativeHandle()), password, C.int(step)))
}

func checkPeakPhysicalBytes(pid int) uint64 {
	return uint64(C.b3_acceptance_peak_footprint(C.int(pid)))
}

func postNativeSleepForCheck() { C.b3_acceptance_post_workspace_sleep() }

func sendNativeTabForCheck(a *application, reverse bool) {
	var backwards C.int
	if reverse {
		backwards = 1
	}
	C.b3_acceptance_tab(C.uintptr_t(a.win.NativeHandle()), backwards)
}

func nativeFocusedLabel(a *application) string {
	label := C.b3_acceptance_focused_label(C.uintptr_t(a.win.NativeHandle()))
	defer C.free(unsafe.Pointer(label))
	return C.GoString(label)
}

func activateNativeAcceptanceWindow(a *application) {
	C.b3_acceptance_activate_key(C.uintptr_t(a.win.NativeHandle()))
}

func ensureNativeCheckWindowIsKey(a *application) {
	C.b3_acceptance_make_key(C.uintptr_t(a.win.NativeHandle()))
}

func ignoreNativeAcceptancePersistentState() { C.b3_acceptance_ignore_persistent_state() }

func nativeControl(win *mygo.Window, label, text string, query bool) bool {
	name := C.CString(label)
	defer C.free(unsafe.Pointer(name))
	var input *C.char
	if text != "" {
		input = C.CString(text)
		defer C.free(unsafe.Pointer(input))
	}
	var findOnly C.int
	if query {
		findOnly = 1
	}
	return C.b3_acceptance_control(C.uintptr_t(win.NativeHandle()), name, input, findOnly) != 0
}

func nativeGeneratorMenu() bool { return C.b3_acceptance_generator_menu() != 0 }

func nativeControlFrame(win *mygo.Window, label string) ([4]float64, bool) {
	name := C.CString(label)
	defer C.free(unsafe.Pointer(name))
	var frame [4]C.double
	ok := C.b3_acceptance_control_frame(C.uintptr_t(win.NativeHandle()), name, &frame[0]) != 0
	return [4]float64{float64(frame[0]), float64(frame[1]), float64(frame[2]), float64(frame[3])}, ok
}

func nativeCloseWindow(win *mygo.Window) {
	C.b3_acceptance_close_window(C.uintptr_t(win.NativeHandle()))
}

func nativeClickControl(win *mygo.Window, label string) bool {
	name := C.CString(label)
	defer C.free(unsafe.Pointer(name))
	return C.b3_acceptance_click_control(C.uintptr_t(win.NativeHandle()), name) != 0
}

func nativeCaptureAccess() bool { return C.b3_acceptance_capture_access() != 0 }

func nativeCaptureInput(action int, x, y float64) bool {
	return C.b3_acceptance_capture_input(C.int(action), C.double(x), C.double(y)) != 0
}

func nativeRequestCaptureAccess() { C.b3_acceptance_request_capture_access() }

func nativeTrayGenerator(handle uintptr, x, y int) int {
	return int(C.b3_acceptance_tray_generator(C.uintptr_t(handle), C.double(x), C.double(y)))
}

func nativeRequestInputAccess() { C.b3_acceptance_request_input_access() }

func nativeFileButtonObserved() bool { return C.b3_acceptance_file_button_observed() != 0 }

func nativeTrayMenuObserved() bool { return C.b3_acceptance_tray_menu_observed() != 0 }
