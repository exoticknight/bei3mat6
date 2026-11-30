//go:build windows

package processhost

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	w "bei3mat6.mygo/internal/workerwire"
)

// A private-file denial cannot distinguish LPAC from ordinary AC. This control
// proves the AAP-only witness is readable by AC and unreadable by LPAC.
func TestLPACWitnessCounterfactual(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "bei3mat6-parser.exe")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", exe, "./cmd/bei3mat6-parser")
	build.Dir = root
	build.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	if err = PrepareParser(exe); err != nil {
		t.Fatal(err)
	}
	witness, cleanup, err := LPACWitness()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for _, lpac := range []bool{false, true} {
		p, err := start(exe, true, false, lpac)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stop := p.Guard(ctx)
		e := w.Encoder{}
		e.U32(uint32(os.Getpid()))
		e.Bytes(nil)
		e.Bytes([]byte(witness))
		e.Bytes(nil)
		e.U64(0)
		var session w.ID
		session[0] = 1
		if err = w.Write(p.Input, w.Message{Op: 1, Request: 1, Session: session, Payload: e.Data}); err != nil {
			p.Close()
			stop()
			cancel()
			t.Fatal(err)
		}
		r, err := w.Read(p.Output)
		p.Close()
		stop()
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		d := w.Decoder{Data: r.Payload}
		flags := d.U32()
		if r.Status != 0 || !r.Response || r.Session != session || flags&1 == 0 || (flags&2 != 0) != lpac {
			t.Fatalf("AAP witness control lpac=%v flags=%x", lpac, flags)
		}
	}
	peer, err := Start(exe, true)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	attacker, err := Start(exe, true)
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stop := attacker.Guard(ctx)
	defer stop()
	e := w.Encoder{}
	e.U32(peer.PID)
	e.Bytes(nil)
	e.Bytes([]byte(witness))
	e.Bytes(nil)
	e.U64(0)
	var session w.ID
	session[0] = 2
	if err = w.Write(attacker.Input, w.Message{Op: 1, Request: 1, Session: session, Payload: e.Data}); err != nil {
		t.Fatal(err)
	}
	r, err := w.Read(attacker.Output)
	if err != nil {
		t.Fatal(err)
	}
	d := w.Decoder{Data: r.Payload}
	flags := d.U32()
	if flags&4 == 0 {
		t.Fatal("same-package peer process accessible")
	}
}

func TestLPACReadOnlyUnicodeDirNoACLModify(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "只读 程序 目录")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "bei3mat6-parser.exe")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", exe, "./cmd/bei3mat6-parser")
	build.Dir = root
	build.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	// Lock down directory and EXE so current user only has RX (no Write, no WriteDAC)
	// and NO parserSID or ALL APPLICATION PACKAGES ACE is present.
	user := os.Getenv("USERNAME")
	lockCmd := exec.Command("icacls", dir, "/inheritance:r", "/grant:r", user+":(OI)(CI)(RX)", "SYSTEM:(OI)(CI)(F)", "BUILTIN\\Administrators:(OI)(CI)(F)")
	if out, err := lockCmd.CombinedOutput(); err != nil {
		t.Fatalf("icacls lock failed: %s %v", out, err)
	}
	t.Cleanup(func() {
		_ = exec.Command("icacls", dir, "/grant", user+":(OI)(CI)(F)", "/T").Run()
	})
	p, err := Start(exe, true)
	if err != nil {
		t.Fatalf("LPAC Start in read-only Unicode dir without EXE ACL failed: %v", err)
	}
	defer p.Close()
	witness, cleanup, err := LPACWitness()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stop := p.Guard(ctx)
	defer stop()
	e := w.Encoder{}
	e.U32(uint32(os.Getpid()))
	e.Bytes(nil)
	e.Bytes([]byte(witness))
	e.Bytes(nil)
	e.U64(0)
	var session w.ID
	session[0] = 3
	if err = w.Write(p.Input, w.Message{Op: 1, Request: 1, Session: session, Payload: e.Data}); err != nil {
		t.Fatal(err)
	}
	r, err := w.Read(p.Output)
	if err != nil {
		t.Fatalf("LPAC read failed (exit=0x%x): %v", p.ExitCode(), err)
	}
	d := w.Decoder{Data: r.Payload}
	flags := d.U32()
	if r.Status != 0 || !r.Response || r.Session != session || flags&7 != 7 {
		t.Fatalf("LPAC probe unexpected: status=%d flags=0x%x", r.Status, flags)
	}
	t.Logf("LPAC succeeded in read-only Unicode dir without EXE ACL! flags=0x%x", flags)
}
