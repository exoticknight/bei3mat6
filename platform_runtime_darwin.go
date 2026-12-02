//go:build cgo

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"bei3mat6.mygo/internal/processhost"
)

const embeddedWorkerRoles = false

func enterPlatformRuntime() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if filepath.Base(executable) == "bei3mat6" && filepath.Base(filepath.Dir(executable)) == "MacOS" {
		runtime := filepath.Join(filepath.Dir(executable), "bei3mat6-runtime")
		return syscall.Exec(runtime, append([]string{runtime}, os.Args[1:]...), os.Environ())
	}
	return nil
}

func probeWorkerExited(pid uint32) bool {
	return pid > 1 && errors.Is(syscall.Kill(int(pid), 0), syscall.ESRCH)
}

func stopPlatformParserJobs() error { return processhost.StopParserJobs() }

func checkPlatformParserLifecycle(exe string) error {
	job, err := processhost.Start(exe, true)
	if err != nil {
		return err
	}
	if err := job.Close(); err != nil {
		return err
	}
	if !probeWorkerExited(job.PID) {
		return errors.New("old parser did not exit")
	}
	return nil
}

func checkPlatformParserLease(exe string) error {
	cancelled, err := processhost.Start(exe, true)
	if err != nil {
		return err
	}
	defer cancelled.Close()
	ctx, cancel := context.WithCancel(context.Background())
	stop := cancelled.Guard(ctx)
	cancel()
	<-cancelled.Done()
	stop()
	if err := cancelled.Close(); err != nil {
		return err
	}
	if !probeWorkerExited(cancelled.PID) {
		return errors.New("cancelled parser did not exit")
	}

	// Keep all parent descriptors open. Only the service-side watchdog can
	// expire this job, which waits for an input frame until it is killed.
	expired, err := processhost.Start(exe, true)
	if err != nil {
		return err
	}
	defer expired.Close()
	timer := time.NewTimer(22 * time.Second)
	defer timer.Stop()
	select {
	case <-expired.Done():
	case <-timer.C:
		return errors.New("parser lease did not expire")
	}
	if err := expired.Close(); err != nil {
		return err
	}
	if expired.ExitCode() != 128+uint32(syscall.SIGKILL) || !probeWorkerExited(expired.PID) {
		return errors.New("expired parser was not killed and reaped")
	}
	return nil
}
