package sessionhost

import (
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func ownedProcessExited(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return true
	}
	proc, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && proc.Proc.P_stat == darwinProcessZombie
}

func TestCleanupExitedGroupBeforeReaping(t *testing.T) {
	command := exec.Command("/bin/sh", "-c", "read line")
	configure(command)
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer command.Wait()
	defer input.Close()

	release, err := contain(command.Process)
	if err != nil {
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		proc, err := unix.SysctlKinfoProc("kern.proc.pid", command.Process.Pid)
		if err != nil {
			t.Fatal(err)
		}
		if proc.Proc.P_stat == darwinProcessZombie {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not reach the unreaped exit state")
		}
		time.Sleep(time.Millisecond)
	}
	if err := release(); err != nil {
		t.Fatalf("cleanup of an exited process group: %v", err)
	}
}
