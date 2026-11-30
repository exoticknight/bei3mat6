//go:build windows

package sessionhost

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"
)

func configure(cmd *exec.Cmd) {
	// This child is the interactive GUI, not a hidden key/parser helper.
	// STARTF_USESHOWWINDOW/SW_HIDE suppresses its first native ShowWindow.
	// CREATE_NO_WINDOW prevents a console for command-line test children
	// without overriding the GUI's own visibility.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

func contain(p *os.Process) (func() error, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.Pid))
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	err = windows.AssignProcessToJobObject(job, h)
	windows.CloseHandle(h)
	if err != nil {
		windows.CloseHandle(job)
		return nil, err
	}
	return func() error {
		defer windows.CloseHandle(job)
		// A lock must not restart a new GUI while an old descendant still
		// holds secrets. Query the tracked Job, not a machine-wide PID list.
		type accounting struct {
			TotalUser, TotalKernel, PeriodUser, PeriodKernel int64
			Faults, Total, Active, Terminated                uint32
		}
		deadline := time.Now().Add(2 * time.Second)
		terminated := false
		for {
			var a accounting
			if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&a)), uint32(unsafe.Sizeof(a)), nil); err != nil {
				return err
			}
			if a.Active == 0 {
				return nil
			}
			if !terminated {
				if err := windows.TerminateJobObject(job, 1); err != nil {
					return err
				}
				terminated = true
			}
			if time.Now().After(deadline) {
				return errors.New("old GUI process tree did not terminate")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}, nil
}
