package main

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestClipboardCoordinatorRevokeBlocksLateCopyAndRetriesOnBusy(t *testing.T) {
	var writes atomic.Int32
	var clearCalls atomic.Int32
	var lastCleared atomic.Value
	tok1 := [16]byte{1, 1, 1, 1}
	tok2 := [16]byte{2, 2, 2, 2}
	ctrl := &secretClipboardController{
		writeFn: func(s string) ([16]byte, error) {
			n := writes.Add(1)
			if n == 1 {
				return tok1, nil
			}
			return tok2, nil
		},
		clearFn: func(tok [16]byte, _ string) (bool, bool) {
			lastCleared.Store(tok)
			return true, false
		},
	}
	ctrl.SetGeneration(1)
	// Consecutive copies: second copy's countdown must stay active and clear tok2 (not cancelled by first).
	if _, stale, err := ctrl.Copy(1, "secret-1", 500*time.Millisecond); err != nil || stale {
		t.Fatalf("first copy failed: stale=%v err=%v", stale, err)
	}
	if _, stale, err := ctrl.Copy(1, "secret-2", 80*time.Millisecond); err != nil || stale {
		t.Fatalf("second copy failed: stale=%v err=%v", stale, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for lastCleared.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got, ok := lastCleared.Load().([16]byte); !ok || got != tok2 {
		t.Fatalf("consecutive copy timer failed to clear latest token: got=%v want=%v", got, tok2)
	}

	// Simulate busy clipboard at lock -> handoff PendingClipboardToken to a NEW controller
	// (simulating the replacement locked GUI process surviving old GUI exit).
	var handoffCleared atomic.Bool
	busyClear := func(tok [16]byte, _ string) (bool, bool) {
		n := clearCalls.Add(1)
		if n <= 4 {
			return false, true
		}
		if tok == tok2 {
			handoffCleared.Store(true)
			return true, false
		}
		return false, false
	}
	ctrl.clearFn = busyClear
	if _, stale, err := ctrl.Copy(1, "secret-before-lock", 30*time.Second); err != nil || stale {
		t.Fatalf("copy before lock failed: stale=%v err=%v", stale, err)
	}
	_, busy, pendingHex := ctrl.RevokeSession(2)
	if !busy || len(pendingHex) != 32 {
		t.Fatalf("expected busy handoff token on lock, got busy=%v token=%q", busy, pendingHex)
	}
	// Stale copy from generation 1 must be blocked without invoking writeFn.
	beforeWrites := writes.Load()
	if _, stale, err := ctrl.Copy(1, "late-secret", 30*time.Second); err != nil || !stale || writes.Load() != beforeWrites {
		t.Fatalf("stale copy was not blocked: stale=%v err=%v", stale, err)
	}
	// Brand-new controller (new locked GUI process) resumes and clears the handed-off token.
	newProcessCtrl := &secretClipboardController{clearFn: busyClear}
	done := make(chan bool, 1)
	newProcessCtrl.ResumePendingClear(pendingHex, func(ok bool) { done <- ok })
	select {
	case ok := <-done:
		if !ok || !handoffCleared.Load() {
			t.Fatalf("replacement process failed to clear handed-off token: ok=%v", ok)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for replacement process to clear busy clipboard")
	}
}
