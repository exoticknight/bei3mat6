package main

import "testing"

func TestSessionRestartOnlyAfterCleanup(t *testing.T) {
	a := &application{ready: true, masterPassword: "synthetic", lastCopied: "", selected: "synthetic", generation: 8}
	called := false
	a.onSessionLocked = func() {
		called = true
		if a.ready || a.worker != nil || a.entries != nil || a.masterPassword != "" || a.selected != "" || a.generation != 9 {
			t.Fatal("restart before session cleanup")
		}
	}
	a.finish("lock")
	if !called {
		t.Fatal("GUI restart not requested")
	}
}
