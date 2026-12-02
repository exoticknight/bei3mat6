//go:build !darwin || !cgo

package main

import "bei3mat6.mygo/internal/processhost"

const embeddedWorkerRoles = true

func enterPlatformRuntime() error               { return nil }
func stopPlatformParserJobs() error             { return nil }
func checkPlatformParserLifecycle(string) error { return nil }
func checkPlatformParserLease(string) error     { return processhost.ErrUnsupported }
