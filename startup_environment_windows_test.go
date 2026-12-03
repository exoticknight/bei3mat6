//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bei3mat6.mygo/internal/vaultworker"
)

func TestPackagedStartupExplorerEnvironment(t *testing.T) {
	exe := buildGUIWorkers(t)
	for _, mode := range []string{"inherited", "explorer-paths", "canonical-executable"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "explorer-paths" {
				for _, name := range []string{"ALLUSERSPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData", "SystemRoot", "USERPROFILE", "WINDIR"} {
					if v := os.Getenv(name); v != "" {
						t.Setenv(name, strings.ReplaceAll(v, `\\`, `\`))
					}
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			path := exe
			if mode == "canonical-executable" {
				path = filepath.Clean(exe)
			}
			t.Logf("worker=%q", path)
			client, err := vaultworker.Start(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err = client.Create(ctx, filepath.Join(t.TempDir(), "synthetic.b3vault"), []byte("Explorer-startup-fixture-2026"), 1); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCopiedPackageStartsWithoutBuildMachineSetup(t *testing.T) {
	packageDir := filepath.Dir(buildGUIWorkers(t))
	dir := t.TempDir()
	for _, name := range []string{"bei3mat6-worker.exe", "bei3mat6-parser.exe"} {
		b, err := os.ReadFile(filepath.Join(packageDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), b, 0700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := vaultworker.Start(ctx, filepath.Join(dir, "bei3mat6-worker.exe"))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = client.Create(ctx, filepath.Join(dir, "synthetic.b3vault"), []byte("Copied-package-synthetic-2026"), 1); err != nil {
		t.Fatal(err)
	}
}
