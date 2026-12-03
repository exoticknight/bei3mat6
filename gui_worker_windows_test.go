//go:build windows

package main

import (
	"os/exec"
	"path/filepath"
	"testing"

	"bei3mat6.mygo/internal/processhost"
)

func buildGUIWorkers(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"bei3mat6-parser", "bei3mat6-worker"} {
		cmd := exec.Command("go", "build", "-ldflags=-H=windowsgui", "-o", filepath.Join(dir, name+".exe"), "./cmd/"+name)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, output)
		}
	}
	if err := processhost.PrepareParser(filepath.Join(dir, "bei3mat6-parser.exe")); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "bei3mat6-worker.exe")
}
