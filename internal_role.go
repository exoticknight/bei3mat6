package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"bei3mat6.mygo/internal/nativemsg"
	"bei3mat6.mygo/internal/parserworker"
	"bei3mat6.mygo/internal/processhost"
	"bei3mat6.mygo/internal/sandbox"
	"bei3mat6.mygo/internal/vaultworker"
)

func isStandaloneWorker(exe string) bool {
	return strings.EqualFold(filepath.Base(exe), "bei3mat6-worker.exe")
}

func startWorker(ctx context.Context, exe string) (*vaultworker.Client, error) {
	if isStandaloneWorker(exe) {
		return vaultworker.Start(ctx, exe)
	}
	return vaultworker.StartBundled(ctx, exe)
}

func parserFor(exe string) sandbox.Parser {
	if isStandaloneWorker(exe) {
		return sandbox.Parser{Executable: filepath.Join(filepath.Dir(exe), "bei3mat6-parser.exe")}
	}
	return sandbox.Parser{Executable: exe, Bundled: true}
}

// Role flags select code, not privilege. The parser is only usable inside
// the AppContainer launched and checked by processhost. No other role runs there.
func runInternalRole() (int, bool) {
	if len(os.Args) == 2 && os.Args[1] == sandbox.RoleArgument {
		if !embeddedWorkerRoles || !processhost.IsSandboxed() {
			return 64, true
		}
		debug.SetTraceback("none")
		if err := parserworker.Serve(os.Stdin, os.Stdout); err != nil {
			return 1, true
		}
		return 0, true
	}
	if processhost.IsSandboxed() {
		return 64, true
	}
	if len(os.Args) >= 2 && os.Args[1] == "--native-messaging" {
		debug.SetTraceback("none")
		host := nativemsg.NewHost(nil)
		if err := host.ServeLoop(os.Stdin, os.Stdout); err != nil {
			return 1, true
		}
		return 0, true
	}
	if len(os.Args) != 2 || os.Args[1] != vaultworker.RoleArgument {
		return 0, false
	}
	if !embeddedWorkerRoles {
		return 64, true
	}
	debug.SetTraceback("none")
	debug.SetMemoryLimit(768 << 20)
	exe, err := os.Executable()
	if err == nil {
		err = vaultworker.ServeBundled(os.Stdin, os.Stdout, exe)
	}
	if err != nil {
		return 1, true
	}
	return 0, true
}
