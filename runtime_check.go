package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/vaultworker"
)

type runtimeCheckReport struct {
	SingleEXE             bool
	Bundled               bool
	Ready                 bool
	Stage                 string
	ErrorCode             string
	WorkerCrashVerified   bool `json:",omitempty"`
	LaunchLocationMatched bool `json:",omitempty"`
}

// A release-binary check of the same hardened worker handshake used by the
// create/open flow. It creates only a temporary synthetic vault and emits only
// stable stage/error codes without secrets, user paths, or environment data.
func checkRuntime(reportPath string) int {
	return checkRuntimeAt(reportPath, "")
}

func checkRuntimeAt(reportPath, expectedExecutable string) int {
	exe, err := os.Executable()
	if err != nil {
		return 1
	}
	result := runtimeCheckReport{
		SingleEXE: runtime.GOOS == "windows" && !isStandaloneWorker(exe),
		Bundled:   true,
		Stage:     "harden",
	}
	if expectedExecutable != "" {
		actualStat, actualErr := os.Stat(exe)
		expectedStat, expectedErr := os.Stat(expectedExecutable)
		result.LaunchLocationMatched = actualErr == nil && expectedErr == nil && os.SameFile(actualStat, expectedStat)
		if !result.LaunchLocationMatched {
			result.Stage, result.ErrorCode = "launch_location", "launch_location_mismatch"
			b, _ := json.MarshalIndent(result, "", "  ")
			_ = os.WriteFile(reportPath, b, 0600)
			return 1
		}
	}
	err = processhost.HardenVault()
	if err != nil {
		result.ErrorCode = "harden_failed"
	} else if err = checkPlatformParserLifecycle(exe); err != nil {
		result.Stage = "parser_lifecycle"
		result.ErrorCode = "parser_shutdown_failed"
	} else {
		result.Stage = "worker_start"
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var c *vaultworker.Client
		c, err = startWorker(ctx, exe)
		if err != nil {
			if errors.Is(err, vaultworker.ErrSandbox) {
				result.ErrorCode = "sandbox_failed"
			} else {
				result.ErrorCode = "worker_start_failed"
			}
		} else {
			result.Stage = "temp_dir"
			var dir string
			dir, err = os.MkdirTemp("", "bei3mat6-runtime-")
			if err != nil {
				result.ErrorCode = "temp_dir_failed"
			} else {
				result.Stage = "vault_create"
				_, err = c.Create(ctx, filepath.Join(dir, "synthetic.b3vault"), []byte("Runtime-check-only-synthetic-2026"), 1)
				if err != nil {
					if errors.Is(err, vaultworker.ErrSandbox) {
						result.ErrorCode = "sandbox_failed"
					} else {
						result.ErrorCode = "vault_create_failed"
					}
				} else {
					result.Stage = "ok"
					result.Ready = true
				}
			}
			// Close worker before removing temp dir so Windows releases the vault handle.
			c.Close()
			if dir != "" {
				_ = os.RemoveAll(dir)
			}
		}
	}
	b, _ := json.MarshalIndent(result, "", "  ")
	if os.WriteFile(reportPath, b, 0600) != nil {
		return 1
	}
	if err != nil {
		return 1
	}
	return 0
}
