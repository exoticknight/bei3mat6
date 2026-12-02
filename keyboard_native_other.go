//go:build !darwin || !cgo

package main

func nativeKeyboardAction(*application, int)       {}
func nativeKeyboardCancelPicker(*application) bool { return false }
