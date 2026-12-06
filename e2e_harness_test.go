//go:build windows || (darwin && b3_business_test)

package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

type e2eSession struct {
	t      *testing.T
	app    *application
	tester *ui.Tester
	posts  chan func()
}

func newE2ESession(t *testing.T, workerPath string) *e2eSession {
	t.Helper()
	posts := make(chan func(), 128)
	app := &application{
		workerPath:      workerPath,
		appearance:      "light",
		preferencesPath: filepath.Join(t.TempDir(), "prefs.json"),
		postUI:          func(fn func()) { posts <- fn },
		sessionState:    sessionState{deleted: map[string]bool{}, kdf: 1},
		navState:        navState{filter: "全部条目"},
	}
	tester := ui.NewTester(app.view, 1280, 800)
	s := &e2eSession{t: t, app: app, tester: tester, posts: posts}
	t.Cleanup(func() {
		app.clearSession()
	})
	return s
}

func (s *e2eSession) pump() {
	for {
		select {
		case fn := <-s.posts:
			fn()
		default:
			s.tester.Frame()
			return
		}
	}
}

func (s *e2eSession) waitUntil(desc string, cond func() bool) {
	s.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		s.pump()
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	s.t.Fatalf("timed out waiting for %s (status=%q)", desc, s.app.status)
}

func (s *e2eSession) createVault(path, password string) {
	s.t.Helper()
	s.app.creating = true
	s.app.path = path
	s.app.masterPassword = password
	s.app.confirmation = password
	s.app.unlock()
	s.waitUntil("vault created and ready", func() bool { return s.app.ready && !s.app.busy })
}

func (s *e2eSession) unlockVault(path, password string) {
	s.t.Helper()
	s.app.creating = false
	s.app.recoveryMode = false
	s.app.path = path
	s.app.masterPassword = password
	s.app.unlock()
	s.waitUntil("vault unlocked and ready", func() bool { return s.app.ready && !s.app.busy && !s.app.summariesLoading })
}
