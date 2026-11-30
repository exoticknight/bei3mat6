package sessionhost

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const darwinProcessZombie = 5 // SZOMB in <sys/proc.h>.

func configure(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// Track the locally spawned GUI group. Launchd-managed XPC services have
// independent lifetimes and need separate cleanup before enabling vaults.
func contain(p *os.Process) (func() error, error) {
	group, err := syscall.Getpgid(p.Pid)
	if err != nil {
		return nil, err
	}
	if group != p.Pid {
		return nil, errors.New("GUI process group is not isolated")
	}
	return func() error {
		if exited, err := signalGUIGroup(group, syscall.SIGKILL); exited || err != nil {
			return err
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			if exited, err := signalGUIGroup(group, 0); exited || err != nil {
				return err
			}
			if time.Now().After(deadline) {
				return errors.New("old GUI process group did not terminate")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}, nil
}

func signalGUIGroup(group int, signal syscall.Signal) (exited bool, err error) {
	err = syscall.Kill(-group, signal)
	switch {
	case errors.Is(err, syscall.ESRCH):
		return true, nil
	case !errors.Is(err, syscall.EPERM):
		return false, err
	}

	// XNU can return EPERM when a group exists but contains only zombies.
	// Consult the kernel before accepting the error as a completed cleanup.
	members, lookupErr := unix.SysctlKinfoProcSlice("kern.proc.pgrp", group)
	if lookupErr != nil {
		return false, errors.Join(err, fmt.Errorf("inspect GUI process group: %w", lookupErr))
	}
	for _, member := range members {
		if member.Proc.P_stat != darwinProcessZombie {
			return false, fmt.Errorf("signal %d to live GUI process group: %w", signal, err)
		}
	}
	return true, nil
}
