//go:build windows

package sandbox

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/recordcodec"
	f "bei3mat6.mygo/internal/vaultformat"
	"golang.org/x/sys/windows"
)

func TestLPACIsolationAndRecordJob(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "bei3mat6-parser.exe")
	build := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", exe, "./cmd/bei3mat6-parser")
	build.Dir = root
	build.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("helper build: %s %v", out, err)
	}
	if err = processhost.PrepareParser(exe); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "private-probe.txt")
	if err = os.WriteFile(victim, []byte("non-secret probe"), 0600); err != nil {
		t.Fatal(err)
	}
	inherited, err := os.Open(victim)
	if err != nil {
		t.Fatal(err)
	}
	defer inherited.Close()
	if err = windows.SetHandleInformation(windows.Handle(inherited.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatal(err)
	}
	parent, err := windows.OpenProcess(windows.PROCESS_VM_READ|windows.PROCESS_DUP_HANDLE, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal("positive process control", err)
	}
	windows.CloseHandle(parent)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal("positive network control", err)
	}
	conn.Close()
	p := Parser{Executable: exe}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	probe, err := p.Probe(ctx, uint32(os.Getpid()), victim, listener.Addr().String(), uint64(inherited.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("LPAC probe: %+v", probe)
	if !probe.AppContainer || !probe.LPAC || !probe.ParentDenied || !probe.FileDenied || !probe.NetworkDenied || !probe.HandleDenied {
		t.Fatal("isolation contract not enforced")
	}
	var id f.ID
	id[0] = 1
	b, err := recordcodec.Encode(recordcodec.Entry{ID: hex.EncodeToString(id[:]), Kind: "text", Title: "synthetic", Text: &recordcodec.Text{Body: "fixture only"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Validate(ctx, id, f.EntryRecord, b); err != nil {
		t.Fatal("valid record", err)
	}
	if err = p.Validate(ctx, id, f.EntryRecord, []byte(`{"ID":"bad","ID":"duplicate"}`)); !errors.Is(err, ErrRejected) {
		t.Fatal("malformed record accepted", err)
	}
}
