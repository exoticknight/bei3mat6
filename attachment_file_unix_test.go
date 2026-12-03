//go:build darwin || linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAttachmentRejectsSelectedFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "image.png")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.png")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, link} {
		a := testApplication(t)
		e := a.current()
		e.changed = false
		done := make(chan struct{})
		go func() {
			a.attachFile(e, path)
			close(done)
		}()
		select {
		case <-done:
			if a.status != "只支持普通附件文件" {
				t.Fatalf("unexpected status: %s", a.status)
			}
		case <-time.After(time.Second):
			t.Fatal("attachment selection blocked on FIFO")
		}
	}
}
