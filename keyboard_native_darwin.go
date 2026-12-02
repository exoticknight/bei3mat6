//go:build darwin && cgo

package main

/*
#include <stdint.h>
void b3_acceptance_keyboard_action(uintptr_t, int);
int b3_acceptance_keyboard_cancel_picker(uintptr_t);
*/
import "C"

func nativeKeyboardAction(a *application, action int) {
	C.b3_acceptance_keyboard_action(C.uintptr_t(a.win.NativeHandle()), C.int(action))
}
func nativeKeyboardCancelPicker(a *application) bool {
	return C.b3_acceptance_keyboard_cancel_picker(C.uintptr_t(a.win.NativeHandle())) != 0
}
