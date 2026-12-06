package main

import "testing"

func TestSessionRestartOnlyAfterCleanup(t *testing.T) {
	a := &application{
		lastCopied:   "",
		sessionState: sessionState{ready: true, generation: 8},
		welcomeState: welcomeState{masterPassword: "synthetic"},
		navState:     navState{selected: "synthetic"},
	}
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

func TestClearSessionResetsCrossSessionState(t *testing.T) {
	a := &application{
		sessionState: sessionState{
			ready:      true,
			generation: 3,
			synthetic:  true,
			kdf:        2,
		},
		navState: navState{
			filter:       "密码",
			activeTag:    "secret-tag",
			tagsExpanded: true,
			settingsTab:  2,
			dataTab:      1,
			drawerOpen:   true,
		},
		modalState: modalState{
			confirmDelete:         true,
			confirmEmptyTrash:     true,
			confirmRestoreHistory: true,
		},
		detailState: detailState{
			detailSerial:   5,
			urlPreviewOpen: true,
		},
		uiFeedbackState: uiFeedbackState{
			copiedKey: "field-密码",
		},
	}
	a.clearSession()
	if a.ready || a.generation != 4 || !a.synthetic || a.kdf != 2 {
		t.Fatalf("unexpected session state after clear: ready=%v gen=%d synthetic=%v kdf=%d", a.ready, a.generation, a.synthetic, a.kdf)
	}
	if a.filter != "全部条目" || a.activeTag != "" || a.tagsExpanded || a.settingsTab != 0 || a.dataTab != 0 || a.drawerOpen {
		t.Fatalf("nav state leaked across sessions: %+v", a.navState)
	}
	if a.confirmDelete || a.confirmEmptyTrash || a.confirmRestoreHistory {
		t.Fatalf("modal state leaked across sessions: %+v", a.modalState)
	}
	if a.urlPreviewOpen || a.detailSerial != 6 || a.copiedKey != "" {
		t.Fatalf("detail/feedback state leaked across sessions: urlPreview=%v serial=%d copiedKey=%q", a.urlPreviewOpen, a.detailSerial, a.copiedKey)
	}
}
