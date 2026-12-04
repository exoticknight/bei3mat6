//go:build windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/egoist/mygo/ui"
	"golang.org/x/sys/windows"
)

func writeExternalPlainClipboard(t *testing.T, text string) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owner := newClipboardOwner()
	if owner != 0 {
		defer procDestroyClipWin.Call(owner)
	}
	if err := openClipboardWithRetry(owner); err != nil {
		t.Fatal(err)
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	u16 := append(utf16.Encode([]rune(text)), 0)
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&u16[0])), len(u16)*2)
	if err := setClipboardBytes(cfUnicodeText, raw); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsSecretClipboardExclusionAndSelectiveClear(t *testing.T) {
	const secret = "Synthetic-Clipboard-Secret-2026!"
	token, err := writeSecretClipboard(secret)
	if err != nil {
		t.Fatalf("writeSecretClipboard: %v", err)
	}
	t.Cleanup(func() {
		clearClipboardIfOwned(token, "")
	})
	got, err := readSecretClipboard()
	if err != nil {
		t.Fatalf("readSecretClipboard: %v", err)
	}
	if got != secret {
		t.Fatalf("clipboard text = %q, want %q", got, secret)
	}
	ok, err := clipboardHasExclusionMarkers()
	if err != nil {
		t.Fatalf("clipboardHasExclusionMarkers: %v", err)
	}
	if !ok {
		t.Fatal("expected Windows clipboard history/cloud/monitor exclusion formats to be present")
	}

	// If another app copies the EXACT SAME text without our ownership nonce,
	// clearClipboardIfOwned must NOT clear the user's clipboard.
	writeExternalPlainClipboard(t, secret)
	if cleared, busy := clearClipboardIfOwned(token, ""); cleared || busy {
		t.Fatalf("cleared external clipboard with same text: cleared=%v busy=%v", cleared, busy)
	}
	got, err = readSecretClipboard()
	if err != nil || got != secret {
		t.Fatalf("external clipboard content disturbed: %q %v", got, err)
	}

	// Re-write with our ownership nonce and verify selective clear succeeds.
	token2, err := writeSecretClipboard(secret)
	if err != nil {
		t.Fatal(err)
	}
	if cleared, busy := clearClipboardIfOwned(token2, ""); !cleared || busy {
		t.Fatalf("failed to clear owned clipboard: cleared=%v busy=%v", cleared, busy)
	}
	got, err = readSecretClipboard()
	if err != nil || got != "" {
		t.Fatalf("expected empty clipboard after owned clear, got %q %v", got, err)
	}
}

func TestSystemLockEventRevokesSessionAndDropsStaleCallbacks(t *testing.T) {
	exe := buildGUIWorkers(t)
	queue := make(chan func(), 32)
	const password = "System-lock-synthetic-password-2026"
	lockedCalled := false
	a := &application{
		workerPath:      exe,
		path:            filepath.Join(t.TempDir(), "syslock.b3vault"),
		creating:        true,
		kdf:             1,
		synthetic:       true,
		masterPassword:  password,
		confirmation:    password,
		filter:          "全部条目",
		postUI:          func(fn func()) { queue <- fn },
		onSessionLocked: func() { lockedCalled = true },
	}
	defer a.clearSession()
	waitIdle := func() {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for a.busy {
			select {
			case fn := <-queue:
				fn()
			case <-time.After(time.Until(deadline)):
				t.Fatalf("timed out waiting for UI completion (status=%q)", a.status)
			}
		}
	}
	a.unlock()
	waitIdle()
	a.save()
	waitIdle()
	if !a.ready || a.worker == nil {
		t.Fatal("expected unlocked session")
	}
	oldGen := a.generation
	oldWorker := a.worker
	a.handleSystemLockEvent("screen-lock")
	if a.ready || a.worker != nil || !lockedCalled {
		t.Fatalf("expected immediate lock: ready=%v worker=%v lockedCalled=%v", a.ready, a.worker != nil, lockedCalled)
	}
	if a.accept(oldGen, oldWorker) {
		t.Fatal("stale callback accepted after system lock")
	}
	select {
	case <-oldWorker.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not exit after system lock")
	}
}

func TestSystemLockDuringInFlightUnlockAbortsAndNeverUnlocks(t *testing.T) {
	exe := buildGUIWorkers(t)
	queue := make(chan func(), 32)
	const password = "Inflight-lock-synthetic-password-2026"
	path := filepath.Join(t.TempDir(), "inflight.b3vault")
	a := &application{
		workerPath:     exe,
		path:           path,
		creating:       true,
		kdf:            1,
		synthetic:      true,
		masterPassword: password,
		confirmation:   password,
		filter:         "全部条目",
		postUI:         func(fn func()) { queue <- fn },
	}
	defer a.clearSession()
	a.unlock()
	if a.ready || !a.busy {
		t.Fatalf("expected in-flight unlock: ready=%v busy=%v", a.ready, a.busy)
	}
	// Fire system lock BEFORE unlock completes.
	a.handleSystemLockEvent("screen-lock")
	if a.ready || a.busy || a.worker != nil {
		t.Fatalf("in-flight unlock not immediately revoked: ready=%v busy=%v worker=%v", a.ready, a.busy, a.worker != nil)
	}
	// Drain any late callback from the aborted unlock goroutine.
	select {
	case fn := <-queue:
		fn()
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for aborted unlock callback")
	}
	if a.ready || a.worker != nil {
		t.Fatalf("late callback unlocked vault after system lock: ready=%v worker=%v", a.ready, a.worker != nil)
	}
}

func TestWindowsSystemLockWatcherReceivesRealWin32Messages(t *testing.T) {
	reasons := make(chan string, 4)
	hwnd, stop, err := startSystemLockWatcherWithHandle(func(reason string) {
		reasons <- reason
	})
	if err != nil {
		t.Fatalf("startSystemLockWatcherWithHandle: %v", err)
	}
	defer stop()
	if hwnd == 0 {
		t.Fatal("expected non-zero hidden watcher HWND")
	}
	procPostMsgW.Call(uintptr(hwnd), wmWTSSessionChange, wtsSessionLock, 0)
	select {
	case got := <-reasons:
		if got != "screen-lock" {
			t.Fatalf("expected screen-lock, got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WM_WTSSESSION_CHANGE")
	}
	procPostMsgW.Call(uintptr(hwnd), wmPowerBroadcast, pbtAPMSuspend, 0)
	select {
	case got := <-reasons:
		if got != "sleep" {
			t.Fatalf("expected sleep, got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WM_POWERBROADCAST")
	}
}

func TestRuntimeCheckNeverLeaksPaths(t *testing.T) {
	const canary = `C:\synthetic-e14-missing-parent\private-path-canary`
	report := filepath.Join(t.TempDir(), "runtime-canary.json")
	exe, err := filepath.Abs("build/windows/bei3mat6.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(exe); err != nil {
		// Build single EXE into temp if build/windows/bei3mat6.exe is absent.
		exe = filepath.Join(t.TempDir(), "bei3mat6.exe")
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-H=windowsgui", "-o", exe, ".")
		if out, bErr := cmd.CombinedOutput(); bErr != nil {
			t.Fatalf("build single EXE: %v\n%s", bErr, out)
		}
	}
	cmd := exec.Command(exe, "--check-runtime", report)
	cmd.Env = append(os.Environ(), "TMP="+canary, "TEMP="+canary)
	_ = cmd.Run() // expected non-zero exit when TEMP does not exist
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("read runtime report: %v", err)
	}
	if strings.Contains(string(b), "private-path-canary") || strings.Contains(string(b), "synthetic-e14-missing-parent") {
		t.Fatalf("runtime diagnostic leaked local path: %s", b)
	}
	var rt runtimeCheckReport
	if err := json.Unmarshal(b, &rt); err != nil {
		t.Fatalf("unmarshal report: %v (%s)", err, b)
	}
	if rt.Ready || rt.Stage != "temp_dir" || rt.ErrorCode != "temp_dir_failed" {
		t.Fatalf("unexpected structured error report: %+v", rt)
	}
}

func TestHardenedWorkerDeniesSameUserVMRead(t *testing.T) {
	exe := buildGUIWorkers(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := startWorker(ctx, exe)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	pid := client.PID()
	// Hosted CI may run with SeDebugPrivilege enabled, which bypasses the
	// process DACL. Check the ordinary same-user boundary on a thread-local
	// copy of the same identity without privileges, not the runner's admin token.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			t.Fatal(err)
		}
	}()
	var peer windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_ADJUST_PRIVILEGES, true, &peer); err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := windows.AdjustTokenPrivileges(peer, true, nil, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	// Ordinary same-user memory/injection/handle OpenProcess calls must be denied by HardenVault DACL.
	for _, tc := range []struct {
		name   string
		access uint32
	}{
		{"PROCESS_VM_READ", windows.PROCESS_VM_READ},
		{"PROCESS_VM_WRITE", windows.PROCESS_VM_WRITE},
		{"PROCESS_DUP_HANDLE", windows.PROCESS_DUP_HANDLE},
		{"PROCESS_CREATE_THREAD", windows.PROCESS_CREATE_THREAD},
	} {
		h, err := windows.OpenProcess(tc.access, false, pid)
		if err == nil {
			windows.CloseHandle(h)
			t.Fatalf("same-user OpenProcess(%s) unexpectedly succeeded on hardened key worker", tc.name)
		}
		if err != windows.ERROR_ACCESS_DENIED {
			t.Fatalf("expected ERROR_ACCESS_DENIED for %s, got %v", tc.name, err)
		}
	}
	// PROCESS_QUERY_LIMITED_INFORMATION must remain allowed for lifecycle monitoring.
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("expected PROCESS_QUERY_LIMITED_INFORMATION to succeed, got %v", err)
	}
	windows.CloseHandle(h)
}

func TestSingleEXEReadOnlyUnicodeDirNoACLModify(t *testing.T) {
	base := t.TempDir()
	roDir := filepath.Join(base, "只读 单文件 程序目录")
	outDir := filepath.Join(base, "可写 输出目录")
	if err := os.MkdirAll(roDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(roDir, "bei3mat6.exe")
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-H=windowsgui", "-o", exe, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build single EXE: %v\n%s", err, out)
	}
	user := os.Getenv("USERNAME")
	lockCmd := exec.Command("icacls", roDir, "/inheritance:r", "/grant:r", user+":(OI)(CI)(RX)", "SYSTEM:(OI)(CI)(F)", "BUILTIN\\Administrators:(OI)(CI)(F)")
	if out, err := lockCmd.CombinedOutput(); err != nil {
		t.Fatalf("icacls lock: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("icacls", roDir, "/grant", user+":(OI)(CI)(F)", "/T").Run()
	})
	runtimeReport := filepath.Join(outDir, "runtime.json")
	checkTemp := filepath.Join(outDir, "rt-tmp")
	if err := os.MkdirAll(checkTemp, 0700); err != nil {
		t.Fatal(err)
	}
	rtCmd := exec.Command(exe, "--check-runtime", runtimeReport)
	rtCmd.Env = append(os.Environ(), "TMP="+checkTemp, "TEMP="+checkTemp)
	if out, err := rtCmd.CombinedOutput(); err != nil {
		b, _ := os.ReadFile(runtimeReport)
		t.Fatalf("--check-runtime failed: %v\n%s\nreport=%s", err, out, b)
	}
	if leftovers, err := os.ReadDir(checkTemp); err != nil || len(leftovers) != 0 {
		t.Fatalf("--check-runtime left temporary vault files behind: %v %v", leftovers, err)
	}
	var rt runtimeCheckReport
	b, err := os.ReadFile(runtimeReport)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rt); err != nil || !rt.SingleEXE || !rt.Bundled || !rt.Ready || rt.Stage != "ok" || rt.ErrorCode != "" {
		t.Fatalf("unexpected runtime report: %s", b)
	}
	sessionReport := filepath.Join(outDir, "session.json")
	if out, err := exec.Command(exe, "--check-session-rebuild", sessionReport).CombinedOutput(); err != nil {
		b, _ := os.ReadFile(sessionReport)
		t.Fatalf("--check-session-rebuild failed: %v\n%s\nreport=%s", err, out, b)
	}
	entries, err := os.ReadDir(roDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "bei3mat6.exe" {
		t.Fatalf("unexpected files in read-only program dir: %v", entries)
	}
}

func TestRevealedPasswordFieldCtrlCRoutesThroughProtectedCopy(t *testing.T) {
	val := "Revealed-Secret-2026"
	intercepted := ""
	tt := ui.NewTester(func(c *ui.Context) {
		ui.TextInput(c, &val).Label("编辑密码").OnCopy(func(sel string) bool {
			intercepted = sel
			return true
		})
	}, 400, 120)
	if err := tt.Click("编辑密码"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Ctrl, ui.KeyA)
	tt.Key(ui.Ctrl, ui.KeyC)
	if intercepted != val || tt.Clipboard() != "" {
		t.Fatalf("Ctrl+C on revealed password input bypassed OnCopy: intercepted=%q hostClipboard=%q", intercepted, tt.Clipboard())
	}
	// Ctrl+X on protected secret input must be disabled (must NOT delete text or write raw clipboard).
	tt.Key(ui.Ctrl, ui.KeyA)
	tt.Key(ui.Ctrl, ui.KeyX)
	if val != "Revealed-Secret-2026" || tt.Clipboard() != "" {
		t.Fatalf("Ctrl+X mutated secret input or wrote raw clipboard: val=%q hostClipboard=%q", val, tt.Clipboard())
	}
}

func TestPersistentSystemLockUnavailableBannerInWorkspace(t *testing.T) {
	a := testApplication(t)
	a.systemLockUnavailable = true
	a.status = "普通状态更新"
	tt := ui.NewTester(a.view, 1180, 820)
	if !tt.HasText("系统锁屏不会自动锁库，请手动锁定") {
		t.Fatalf("persistent WTS failure banner missing from workspace: %v", tt.Texts())
	}
}
