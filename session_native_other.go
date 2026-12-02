//go:build !darwin || !cgo

package main

import (
	"errors"

	"github.com/egoist/mygo"
)

func replaceNativeProofText(*application, string, string) bool            { return false }
func pressNativeProofCheckbox(*application, string) bool                  { return false }
func pressNativeProofPopup(*application, string) bool                     { return false }
func isolateNativeProofClipboard(*application) (func(string) bool, error) { return nil, nil }

func checkNativeWindowAndSave(*application) error      { return nil }
func startNativeFilePanelCheck(*application, bool)     {}
func cancelNativeWelcomeSavePanel(*application)        {}
func startNativeQRPanelCheck(*application, *entry)     {}
func startNativeFileConfirmation(string, string) bool  { return false }
func nativeFilePressAttempted() bool                   { return false }
func nativeComposeSearch(*application, int) bool       { return false }
func nativeUnlockAccess(*application, string, int) int { return 0 }
func checkPeakPhysicalBytes(int) uint64                { return 0 }
func postNativeSleepForCheck()                         {}
func sendNativeTabForCheck(*application, bool)         {}
func nativeFocusedLabel(*application) string           { return "" }
func ensureNativeCheckWindowIsKey(*application)        {}
func ignoreNativeAcceptancePersistentState()           {}

func nativeControl(*mygo.Window, string, string, bool) bool { return false }
func nativeControlFrame(*mygo.Window, string) ([4]float64, bool) {
	return [4]float64{}, false
}
func nativeGeneratorMenu() bool      { return false }
func nativeCloseWindow(*mygo.Window) {}

func nativeClickControl(*mygo.Window, string) bool { return false }

func nativeCaptureAccess() bool                     { return false }
func nativeCaptureInput(int, float64, float64) bool { return false }

func nativeRequestCaptureAccess() {}

func nativeTrayGenerator(uintptr, int, int) int { return -1 }

func nativeRequestInputAccess() {}

func nativeFileButtonObserved() bool { return false }

func nativeTrayMenuObserved() bool { return false }

func cancelNativeExportPanel(*application) {}

func cancelNativeAttachmentExportPanel(*application) {}
func sendNativeEscapeForCheck(*application)          {}

func newNativeQRClipboard(*application) (func([]byte, string) bool, error) {
	return nil, errors.New("isolated native pasteboard unavailable")
}

func activateNativeAcceptanceWindow(*application) {}
